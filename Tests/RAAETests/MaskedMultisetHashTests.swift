import Crypto
import Testing

@testable import RAAE

/// The masked multiset hash of draft-sullivan-seal-concrete-01 §5.1: an `Nh`-octet
/// keyed snapshot under "snap_acc", and `wrapped_acc` masked under "acc_mask".
@Suite("masked multiset hash (seal-concrete-01)")
struct MaskedMultisetHashTests {
	/// contrib, accumulator and snap_acc match the vector, and `verify` accepts it.
	@Test(
		.disabled("pending: masked multiset hash follows seal-concrete-01"),
		arguments: ["D1", "D9", "D16", "D17"])
	func snapshotMatchesAppendixD(vector: String) throws {
		Issue.record("not yet written")
	}

	/// `publishedState` returns snap_acc and `acc XOR acc_mask(n_seg, snap_acc)`; the
	/// vectors list the latter under `derived_fields`.
	@Test(
		.disabled("pending: masked multiset hash follows seal-concrete-01"),
		arguments: ["D1", "D9", "D16", "D17"])
	func publishedStateMatchesVector(vector: String) throws {
		Issue.record("not yet written")
	}

	/// The rewrite of segment 0 gives new_contrib, acc_delta, new_accumulator and
	/// new_snap_acc.
	@Test(
		.disabled("pending: masked multiset hash follows seal-concrete-01"),
		arguments: ["D16", "D17"])
	func rewriteMatchesAppendixD(vector: String) throws {
		Issue.record("not yet written")
	}

	/// A segment tag altered without recomputing the snapshot fails `verify` (the
	/// D.22 shape, whose values the draft does not print).
	@Test(.disabled("pending: masked multiset hash follows seal-concrete-01"))
	func tamperedTagFailsVerify() throws {
		Issue.record("not yet written")
	}

	/// A snapshot honestly computed over indices {0, 2} at n_seg = 2 fails `verify`:
	/// the presented indices must be exactly 0..n_seg-1, each once.
	@Test(.disabled("pending: masked multiset hash follows seal-concrete-01"))
	func nonContiguousIndicesFailVerify() throws {
		Issue.record("not yet written")
	}
}
