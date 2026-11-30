import Crypto
import Testing

@testable import RAAE

/// The package-only draft-02 revision derives exactly what shipped clients derived,
/// and only for the shipped `SEAL-simple` tuple.
@Suite("draft-02 SEAL-simple schedule")
struct Draft02ScheduleTests {
	/// Under `.draft02SealSimple` the F.23 vector's commitment, payload_key,
	/// nonce_base, nonce, ciphertext and tag are reproduced.
	@Test(.disabled("pending: schedule derives raae-04 values"))
	func draft02RevisionReproducesF23() throws {
		Issue.record("not yet written")
	}

	/// `.draft02SealSimple` is refused for anything but the `SEAL-simple` row:
	/// `SEAL-RO-v1`, 65536, derived nonce, epoch_length 32, `snap_id 0x0000`.
	@Test(.disabled("pending: schedule derives raae-04 values"))
	func draft02RevisionRejectsOtherTuples() throws {
		Issue.record("not yet written")
	}

	/// The same CEK, salt and parameters give different commitments and payload keys
	/// under the two revisions, so neither opens the other's objects.
	@Test(.disabled("pending: schedule derives raae-04 values"))
	func revisionsDeriveDistinctSchedules() throws {
		Issue.record("not yet written")
	}
}
