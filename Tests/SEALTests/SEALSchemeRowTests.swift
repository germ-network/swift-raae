import RAAE
import Testing

@testable import SEAL

/// Named instantiations take their row's epoch_length whatever the nonce size
/// (draft-sullivan-seal-concrete-01 §7).
@Suite("SEAL scheme rows")
struct SEALSchemeRowTests {
	/// Every scheme's configuration has its row's epoch_length: 32 for simple, 16
	/// otherwise.
	@Test(.disabled("pending: named instantiations take their row epoch_length"))
	func rowEpochLengthStands() throws {
		Issue.record("not yet written")
	}
}
