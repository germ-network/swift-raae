import Crypto
import RAAE
import Testing

@testable import SEAL

/// The rewriter: `RewriteSeg` over a verified `SEAL-RW-v1` object (§4.9.2),
/// with the accumulator recomputed internally from the verified tags and the §5.9
/// budgets continued from the persisted ``SEALUsageState``.
@Suite("SEAL rewriter")
struct SEALRewriteTests {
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

	@Test func rewriteBudgetsAreHardStops() throws {
		// Derived MRAE hot-rewrite cap (§5.9.7.4): advantage 2^-106 ⇒ birthday 11;
		// segmentMax 16384 ⇒ log2 L = 10 ⇒ perSegmentLog2 = 1 ⇒ 2 encryptions per
		// segment. The authoring write used one; the first rewrite is the second and
		// last, the next throws.
		let siv = try SEALConfiguration(
			profile: .readWrite, aeadID: 0x001F, kdfID: 0x0001, segmentMax: 16384)
		let cek = SEALConfiguration.generateCEK()
		let writer = try siv.startEncryption(cek: cek)
		let segment = try writer.encrypt(
			[1], at: SegmentPosition(index: 0, isFinal: true))
		let object = try writer.finalize()
		let rewriter = try SEALConfiguration.resumeWritingForTesting(
			configuration: siv, cek: cek, header: object.header,
			snapshot: object.snapshot!.keyedSnapshot, segments: [segment],
			usageState: object.usageState, advantageLog2: 106)
		let (replacement, _) = try rewriter.rewrite([2], replacing: segment)
		#expect(throws: SEALError.segmentBudgetExceeded(index: 0, limitLog2: 1)) {
			_ = try rewriter.rewrite([3], replacing: replacement)
		}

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
