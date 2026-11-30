import Crypto
import Foundation
import RAAE
import TestSupport
import Testing

@testable import SEAL

/// The engine publishes the seal-concrete-01 masked multiset hash state: an
/// `Nh`-octet keyed snapshot that SnapVerify and resume consume, plus the wrapped
/// accumulator a host stores as the aux region.
@Suite("SEAL snapshot state")
struct SEALSnapshotTests {
	private func author(_ config: SEALConfiguration, cek: SymmetricKey, count: Int) throws
		-> (object: SealedObject, segments: [SealedSegment])
	{
		let writer = try config.startEncryption(cek: cek)
		var segments: [SealedSegment] = []
		for index in 0..<count {
			segments.append(
				try writer.encrypt(
					[UInt8](repeating: UInt8(index), count: 10),
					at: SegmentPosition(
						index: UInt64(index), isFinal: index == count - 1)))
		}
		return (try writer.finalize(), segments)
	}

	/// `finalize` on a `SEAL-RW-v1` object returns a ``SEALSnapshot`` whose keyed
	/// snapshot verifies over the written segments and whose wrapped accumulator
	/// equals the masked accumulator over them, not the raw one.
	@Test func finalizePublishesKeyedSnapshotAndWrappedAccumulator() throws {
		let config = try SEALConfiguration(
			profile: .readWrite, aeadID: 0x0002, kdfID: 0x0001)
		let cek = SEALConfiguration.generateCEK()
		let (object, segments) = try author(config, cek: cek, count: 3)
		let snapshot = try #require(object.snapshot)
		#expect(snapshot.keyedSnapshot.count == 32)
		#expect(snapshot.wrappedAccumulator.count == 32)

		let reader = try config.startDecryption(cek: cek, header: object.header)
		try reader.verifySnapshot(snapshot.keyedSnapshot, segments: segments)

		let hash = MaskedMultisetHash(schedule: reader.schedule)
		let acc = hash.accumulator(
			segments: segments.map {
				(index: $0.position.index, tag: $0.tag(length: 16))
			})
		let state = hash.publishedState(segmentCount: 3, accumulator: acc)
		#expect(snapshot.keyedSnapshot == state.keyedSnapshot)
		#expect(snapshot.wrappedAccumulator == state.wrappedAccumulator)
		#expect(snapshot.wrappedAccumulator != acc)
	}

	/// finalize → resumeWriting(keyed snapshot) → rewrite → verifySnapshot on the
	/// new state succeeds, and the pre-rewrite keyed snapshot no longer verifies.
	@Test func resumeAndRewriteRoundTrip() throws {
		let config = try SEALConfiguration(
			profile: .readWrite, aeadID: 0x0002, kdfID: 0x0001)
		let cek = SEALConfiguration.generateCEK()
		let (object, segments) = try author(config, cek: cek, count: 3)
		let first = try #require(object.snapshot)
		let rewriter = try config.resumeWriting(
			cek: cek, header: object.header, snapshot: first.keyedSnapshot,
			segments: segments, usageState: object.usageState)
		let (replacement, second) = try rewriter.rewrite([9], replacing: segments[1])
		#expect(second != first)

		let reader = try config.startDecryption(cek: cek, header: object.header)
		let updated = [segments[0], replacement, segments[2]]
		try reader.verifySnapshot(second.keyedSnapshot, segments: updated)
		#expect(throws: SEALError.snapshotMismatch) {
			try reader.verifySnapshot(first.keyedSnapshot, segments: updated)
		}

		// The new state resumes again, using only its keyed snapshot.
		_ = try config.resumeWriting(
			cek: cek, header: object.header, snapshot: second.keyedSnapshot,
			segments: updated, usageState: rewriter.usageState)
		// A wrapped_acc is not a keyed snapshot.
		#expect(throws: SEALError.snapshotMismatch) {
			_ = try config.resumeWriting(
				cek: cek, header: object.header, snapshot: first.wrappedAccumulator,
				segments: segments, usageState: object.usageState)
		}
	}

	/// Resuming the D.17 object and rewriting segment 0 reproduces its new ciphertext,
	/// new_snap_acc and the derived new_wrapped_acc. D.17 is the derived-nonce
	/// vector, so the rewrite is deterministic; D.16's random nonce is pinned at the
	/// core layer instead.
	@Test func rewriteMatchesD17() throws {
		let v = try Vectors.load("D17")
		let config = try SEALConfiguration(
			profile: .readWrite, aeadID: 0x001F, kdfID: 0x0001, segmentMax: 65536,
			epochLength: 0)
		let cek = SymmetricKey(data: Hex.decode(v["cek_hex"] as! String))
		let header = SealedObjectHeader(
			payloadInfo: Vectors.payloadInfo(from: v),
			commitment: Hex.decode(
				(v["schedule"] as! [String: Any])["commitment_hex"] as! String))
		let segments = Vectors.sealedSegments(from: v)
		let rewriteBlock = v["rewrite_segment_0"] as! [String: Any]
		let rewriter = try config.resumeWriting(
			cek: cek, header: header, snapshot: Vectors.snapshot(from: v),
			segments: segments,
			usageState: SEALUsageState(epochCounts: [0: 1, 1: 1]))

		// An identical rewrite is deterministic here: it reproduces the segment and
		// leaves the published state as it was.
		let reader = try config.startDecryption(cek: cek, header: header)
		let (same, sameState) = try rewriter.rewrite(
			try reader.decrypt(segments[0]), replacing: segments[0])
		#expect(same == segments[0])
		#expect(sameState.keyedSnapshot == Vectors.snapshot(from: v))
		#expect(
			Hex.encode(sameState.wrappedAccumulator)
				== (v["snapshot"] as! [String: Any])["wrapped_acc_hex"] as? String)

		let (replacement, snapshot) = try rewriter.rewrite(
			Hex.decode(rewriteBlock["new_plaintext_hex"] as! String),
			replacing: segments[0])
		#expect(
			Hex.encode(replacement.ciphertext)
				== (rewriteBlock["new_ciphertext_hex"] as! String)
				+ (rewriteBlock["new_tag_hex"] as! String))
		#expect(
			Hex.encode(snapshot.keyedSnapshot) == rewriteBlock["new_snap_acc_hex"]
				as? String)
		#expect(
			Hex.encode(snapshot.wrappedAccumulator)
				== rewriteBlock["new_wrapped_acc_hex"] as? String)
	}
}
