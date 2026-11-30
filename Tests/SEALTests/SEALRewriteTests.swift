import Crypto
import RAAE
import TestSupport
import Testing

@testable import SEAL

/// The rewriter: `RewriteSeg` over a verified `SEAL-RW-v1` object (raae-04 §4.9.2),
/// with the accumulator recomputed internally from the verified tags and the §5.8
/// budgets continued from the persisted ``SEALUsageState``.
@Suite("SEAL rewriter")
struct SEALRewriteTests {
	/// The random-nonce path over appendix D.16.1's object: resume verifies, the
	/// rewrite round-trips under a fresh nonce, every segment of the updated set
	/// decrypts, the old snapshot dies, and stale segment copies are rejected.
	@Test func randomModeRewriteLifecycleOverD16Vector() throws {
		let v = try Vectors.load("D16")
		let config = try SEALConfiguration(
			profile: .readWrite, aeadID: 0x0002, kdfID: 0x0001, segmentMax: 65536,
			epochLength: 16)
		let cek = SymmetricKey(data: Hex.decode(v["cek_hex"] as! String))
		let header = SealedObjectHeader(
			payloadInfo: Vectors.payloadInfo(from: v),
			commitment: Hex.decode(
				(v["schedule"] as! [String: Any])["commitment_hex"] as! String))
		let segments = Vectors.sealedSegments(from: v)
		let snapshot = Vectors.snapshot(from: v)
		let reader = try config.startDecryption(cek: cek, header: header)
		let originals = try segments.map { try reader.decrypt($0) }

		let rewriter = try config.resumeWriting(
			cek: cek, header: header, snapshot: snapshot, segments: segments,
			usageState: SEALUsageState(epochCounts: [0: 2]))
		let block = v["rewrite_segment_0"] as! [String: Any]
		let newPlaintext = Hex.decode(block["new_plaintext_hex"] as! String)
		let (replacement, published) = try rewriter.rewrite(
			newPlaintext, replacing: segments[0])

		// A fresh nonce gives new bytes; the replacement keeps its position and
		// decrypts to the new plaintext, and the other segment is untouched.
		#expect(replacement.position == segments[0].position)
		#expect(replacement.nonce != segments[0].nonce)
		let updated = [replacement, segments[1]]
		#expect(try updated.map { try reader.decrypt($0) } == [newPlaintext, originals[1]])
		try reader.verifySnapshot(published.keyedSnapshot, segments: updated)
		#expect(throws: SEALError.snapshotMismatch) {
			try reader.verifySnapshot(snapshot, segments: updated)
		}
		#expect(throws: SEALError.segmentNotInVerifiedSet(0)) {
			_ = try rewriter.rewrite([1, 2, 3], replacing: segments[0])
		}
		#expect(rewriter.usageState.epochCounts[0] == 3)
	}

	@Test func resumeRefusesWriteOnceAndBadSnapshots() throws {
		// SEAL-RO-v1: "an encryptor MUST NOT rewrite a segment once written."
		let ro = try SEALConfiguration(profile: .readOnly, aeadID: 0x0002, kdfID: 0x0001)
		let roCEK = SEALConfiguration.generateCEK()
		let roWriter = try ro.startEncryption(cek: roCEK)
		let roSegment = try roWriter.encrypt(
			[1], at: SegmentPosition(index: 0, isFinal: true))
		let roObject = try roWriter.finalize()
		#expect(throws: SEALError.writeOnceProfileForbidsRewrite) {
			_ = try ro.resumeWriting(
				cek: roCEK, header: roObject.header, snapshot: [],
				segments: [roSegment], usageState: roObject.usageState)
		}

		// RW: a snapshot that does not match the presented set refuses to resume.
		let rw = try SEALConfiguration(profile: .readWrite, aeadID: 0x0002, kdfID: 0x0001)
		let cek = SEALConfiguration.generateCEK()
		let writer = try rw.startEncryption(cek: cek)
		let segment = try writer.encrypt(
			[1], at: SegmentPosition(index: 0, isFinal: true))
		let object = try writer.finalize()
		var wrongSnapshot = object.snapshot!.keyedSnapshot
		wrongSnapshot[0] ^= 1
		#expect(throws: SEALError.snapshotMismatch) {
			_ = try rw.resumeWriting(
				cek: cek, header: object.header, snapshot: wrongSnapshot,
				segments: [segment], usageState: object.usageState)
		}
	}

	/// A rewrite replaces the segment's tag in the verified set, so the pre-rewrite copy
	/// can no longer be rewritten, and each rewrite is metered in its epoch.
	@Test func rewriteRetiresTheOldCopyAndCountsUsage() throws {
		let rw = try SEALConfiguration(profile: .readWrite, aeadID: 0x0002, kdfID: 0x0001)
		let cek = SEALConfiguration.generateCEK()
		let writer = try rw.startEncryption(cek: cek)
		let segment = try writer.encrypt(
			[1], at: SegmentPosition(index: 0, isFinal: true))
		let object = try writer.finalize()
		#expect(object.usageState.epochCounts[0] == 1)
		let rewriter = try rw.resumeWriting(
			cek: cek, header: object.header, snapshot: object.snapshot!.keyedSnapshot,
			segments: [segment], usageState: object.usageState)
		let (replacement, _) = try rewriter.rewrite([2], replacing: segment)
		#expect(rewriter.usageState.epochCounts[0] == 2)
		#expect(throws: SEALError.segmentNotInVerifiedSet(0)) {
			_ = try rewriter.rewrite([3], replacing: segment)
		}
		_ = try rewriter.rewrite([3], replacing: replacement)
		#expect(rewriter.usageState.epochCounts[0] == 3)
	}

	/// Counters only describe encryptions the engine performed: a resumed random-nonce
	/// object has no workload to carry, so stray `pairBlocks` in the incoming state are
	/// not echoed back.
	@Test func randomModeUsageStateCarriesNoWorkload() throws {
		let rw = try SEALConfiguration(profile: .readWrite, aeadID: 0x0002, kdfID: 0x0001)
		let cek = SEALConfiguration.generateCEK()
		let writer = try rw.startEncryption(cek: cek)
		let segment = try writer.encrypt([1], at: SegmentPosition(index: 0, isFinal: true))
		let object = try writer.finalize()
		#expect(object.usageState.pairBlocks.isEmpty)
		let rewriter = try rw.resumeWriting(
			cek: cek, header: object.header, snapshot: object.snapshot!.keyedSnapshot,
			segments: [segment],
			usageState: SEALUsageState(epochCounts: [0: 1], pairBlocks: [0: 9]))
		#expect(rewriter.usageState == SEALUsageState(epochCounts: [0: 1]))
	}

	@Test func rewriteBudgetsAreHardStops() throws {
		// Random-mode epoch cap: advantage 2^-91 ⇒ 8 per epoch key; the authoring
		// pass already spent all 8 (epochLength 4 ⇒ indices 0..7 share epoch 0).
		let gcm = try SEALConfiguration(
			profile: .readWrite, aeadID: 0x0002, kdfID: 0x0001, epochLength: 4)
		let gcmCEK = SEALConfiguration.generateCEK()
		let gcmWriter = try gcm.startEncryption(cek: gcmCEK)
		var segments: [SealedSegment] = []
		for i in 0..<8 {
			segments.append(
				try gcmWriter.encrypt(
					[1], at: SegmentPosition(index: UInt64(i), isFinal: i == 7))
			)
		}
		let gcmObject = try gcmWriter.finalize()
		let gcmRewriter = try SEALConfiguration.resumeWritingForTesting(
			configuration: gcm, cek: gcmCEK, header: gcmObject.header,
			snapshot: gcmObject.snapshot!.keyedSnapshot, segments: segments,
			usageState: gcmObject.usageState, advantageLog2: 91)
		#expect(throws: SEALError.epochBudgetExceeded(epochIndex: 0, limitLog2: 3)) {
			_ = try gcmRewriter.rewrite([2], replacing: segments[0])
		}
	}
}
