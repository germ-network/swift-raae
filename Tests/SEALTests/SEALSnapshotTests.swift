import Crypto
import Foundation
import RAAE
import Testing

@testable import SEAL

/// The engine publishes the seal-concrete-01 masked multiset hash state: an
/// `Nh`-octet keyed snapshot that SnapVerify and resume consume, plus the wrapped
/// accumulator a host stores as the aux region.
@Suite("SEAL snapshot state")
struct SEALSnapshotTests {
	/// `finalize` on a `SEAL-RW-v1` object returns a ``SEALSnapshot`` whose keyed
	/// snapshot verifies over the written segments and whose wrapped accumulator
	/// unmasks to their accumulator.
	@Test(.disabled("pending: engine publishes seal-concrete-01 snapshot state"))
	func finalizePublishesKeyedSnapshotAndWrappedAccumulator() throws {
		Issue.record("not yet written")
	}

	/// finalize → resumeWriting(keyed snapshot) → rewrite → verifySnapshot on the
	/// new state succeeds, and the pre-rewrite keyed snapshot no longer verifies.
	@Test(.disabled("pending: engine publishes seal-concrete-01 snapshot state"))
	func resumeAndRewriteRoundTrip() throws {
		Issue.record("not yet written")
	}

	/// Resuming the D.17 object and rewriting segment 0 reproduces its new ciphertext,
	/// new_snap_acc and the derived new_wrapped_acc. D.17 is the derived-nonce
	/// vector, so the rewrite is deterministic; D.16's random nonce is pinned at the
	/// core layer instead.
	@Test(.disabled("pending: engine publishes seal-concrete-01 snapshot state"))
	func rewriteMatchesD17() throws {
		Issue.record("not yet written")
	}
}
