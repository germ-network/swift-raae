import Crypto
import Testing

@testable import RAAE

/// The masked multiset hash of draft-sullivan-seal-concrete-01 §5.1: an `Nh`-octet
/// keyed snapshot under "snap_acc", and `wrapped_acc` masked under "acc_mask".
@Suite("masked multiset hash (seal-concrete-01)")
struct MaskedMultisetHashTests {
	private func tags(_ v: [String: Any]) -> [(index: UInt64, tag: [UInt8])] {
		Vectors.segments(from: v).map {
			(UInt64($0["index"] as! Int), Hex.decode($0["tag_hex"] as! String))
		}
	}

	/// contrib, accumulator and snap_acc match the vector, and `verify` accepts it.
	@Test(arguments: ["D1", "D9", "D16", "D17"])
	func snapshotMatchesAppendixD(vector: String) throws {
		let v = try Vectors.load(vector)
		let hash = MaskedMultisetHash(schedule: try Vectors.schedule(from: v))
		let segments = tags(v)
		let snap = v["snapshot"] as! [String: Any]
		for (segment, expected) in zip(segments, Vectors.segments(from: v)) {
			#expect(
				Hex.encode(
					hash.contribution(index: segment.index, tag: segment.tag))
					== expected["contrib_hex"] as? String)
		}
		let acc = hash.accumulator(segments: segments)
		#expect(Hex.encode(acc) == snap["accumulator_hex"] as? String)
		let keyed = hash.keyedSnapshot(
			segmentCount: UInt64(segments.count), accumulator: acc)
		#expect(Hex.encode(keyed) == snap["snap_acc_hex"] as? String)
		#expect(keyed.count == hash.outputSize)
		#expect(hash.verify(snapshot: keyed, segments: segments))
	}

	/// `publishedState` returns snap_acc and `acc XOR acc_mask(n_seg, snap_acc)`; the
	/// vectors list the latter under `derived_fields`.
	@Test(arguments: ["D1", "D9", "D16", "D17"])
	func publishedStateMatchesVector(vector: String) throws {
		let v = try Vectors.load(vector)
		let hash = MaskedMultisetHash(schedule: try Vectors.schedule(from: v))
		let segments = tags(v)
		let snap = v["snapshot"] as! [String: Any]
		let state = hash.publishedState(
			segmentCount: UInt64(segments.count),
			accumulator: hash.accumulator(segments: segments))
		#expect(Hex.encode(state.keyedSnapshot) == snap["snap_acc_hex"] as? String)
		#expect(Hex.encode(state.wrappedAccumulator) == snap["wrapped_acc_hex"] as? String)
	}

	/// The rewrite of segment 0 gives new_contrib, acc_delta, new_accumulator and
	/// new_snap_acc.
	@Test(arguments: ["D16", "D17"])
	func rewriteMatchesAppendixD(vector: String) throws {
		let v = try Vectors.load(vector)
		let hash = MaskedMultisetHash(schedule: try Vectors.schedule(from: v))
		let segments = tags(v)
		let rewrite = v["rewrite_segment_0"] as! [String: Any]
		let newTag = Hex.decode(rewrite["new_tag_hex"] as! String)
		#expect(
			Hex.encode(hash.contribution(index: 0, tag: newTag))
				== rewrite["new_contrib_hex"] as? String)
		let delta = hash.rewriteDelta(index: 0, oldTag: segments[0].tag, newTag: newTag)
		#expect(Hex.encode(delta) == rewrite["acc_delta_hex"] as? String)

		let acc = hash.accumulator(segments: segments)
		let newAcc = hash.rewrittenAccumulator(
			accumulator: acc, index: 0, oldTag: segments[0].tag, newTag: newTag)
		#expect(Hex.encode(newAcc) == rewrite["new_accumulator_hex"] as? String)
		let state = hash.publishedState(
			segmentCount: UInt64(segments.count), accumulator: newAcc)
		#expect(Hex.encode(state.keyedSnapshot) == rewrite["new_snap_acc_hex"] as? String)
		#expect(
			Hex.encode(state.wrappedAccumulator) == rewrite["new_wrapped_acc_hex"]
				as? String)
		var rewritten = segments
		rewritten[0].tag = newTag
		#expect(hash.verify(snapshot: state.keyedSnapshot, segments: rewritten))
		#expect(!hash.verify(snapshot: state.keyedSnapshot, segments: segments))
	}

	/// A segment tag altered without recomputing the snapshot fails `verify` (the
	/// D.22 shape, whose values the draft does not print).
	@Test func tamperedTagFailsVerify() throws {
		let v = try Vectors.load("D16")
		let hash = MaskedMultisetHash(schedule: try Vectors.schedule(from: v))
		let segments = tags(v)
		let keyed = Hex.decode((v["snapshot"] as! [String: Any])["snap_acc_hex"] as! String)
		#expect(hash.verify(snapshot: keyed, segments: segments))
		var tampered = segments
		tampered[0].tag[0] ^= 0x01
		#expect(!hash.verify(snapshot: keyed, segments: tampered))
		// The snapshot is exactly Nh octets: a longer value never verifies.
		#expect(!hash.verify(snapshot: keyed + keyed, segments: segments))
	}

	/// A snapshot honestly computed over indices {0, 2} at n_seg = 2 fails `verify`:
	/// the presented indices must be exactly 0..n_seg-1, each once.
	@Test func nonContiguousIndicesFailVerify() throws {
		let v = try Vectors.load("D16")
		let hash = MaskedMultisetHash(schedule: try Vectors.schedule(from: v))
		let tags = tags(v)
		let gapped = [
			(index: UInt64(0), tag: tags[0].tag), (index: UInt64(2), tag: tags[1].tag),
		]
		// The honest snapshot over the gapped set, at n_seg = 2.
		let acc = hash.accumulator(segments: gapped)
		let snapshot = hash.keyedSnapshot(segmentCount: 2, accumulator: acc)
		#expect(!hash.verify(snapshot: snapshot, segments: gapped))
		// A repeated index with the right count fails too.
		let repeated = [
			(index: UInt64(0), tag: tags[0].tag), (index: UInt64(0), tag: tags[0].tag),
		]
		let repeatedSnapshot = hash.keyedSnapshot(
			segmentCount: 2, accumulator: hash.accumulator(segments: repeated))
		#expect(!hash.verify(snapshot: repeatedSnapshot, segments: repeated))
		// The contiguous set verifies, and its order does not matter.
		let honest = hash.keyedSnapshot(
			segmentCount: 2, accumulator: hash.accumulator(segments: tags))
		#expect(hash.verify(snapshot: honest, segments: tags.reversed()))
	}
}
