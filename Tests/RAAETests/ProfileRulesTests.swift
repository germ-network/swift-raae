import Crypto
import Testing

@testable import RAAE

/// The schedule's profile tuple rules follow draft-sullivan-seal-concrete-01
/// Table 5.
@Suite("profile admission (seal-concrete-01)")
struct ProfileRulesTests {
	/// `SEAL-RO-v1` admits the masked multiset hash as well as no authenticator.
	@Test(.disabled("pending: profile rules follow seal-concrete-01"))
	func readOnlyAdmitsMaskedMultisetHash() throws {
		Issue.record("not yet written")
	}

	/// `SEAL-AO-v1` is not implemented, so the schedule rejects it for every tuple
	/// rather than half-validating it as an unknown protocol ID.
	@Test(.disabled("pending: profile rules follow seal-concrete-01"))
	func appendOnlyIsRejected() throws {
		Issue.record("not yet written")
	}
}
