import Crypto
import Testing

@testable import RAAE

/// The key schedule and segment layer reproduce draft-sullivan-seal-concrete-01
/// Appendix D, whose `payload_info` carries `segment_commitment` and whose
/// snapshot key uses the label "snap_key".
@Suite("raae-04 key schedule")
struct Raae04ScheduleTests {
	/// commitment, payload_key, snap_key and (derived mode) nonce_base match the vector.
	@Test(
		.disabled("pending: schedule derives raae-04 values"),
		arguments: ["D1", "D5", "D9", "D16", "D17", "D23"])
	func scheduleMatchesAppendixD(vector: String) throws {
		Issue.record("not yet written")
	}

	/// Every segment's key, nonce, AAD, ciphertext and tag match the vector, in both
	/// the encrypt and decrypt directions.
	@Test(
		.disabled("pending: schedule derives raae-04 values"),
		arguments: ["D1", "D5", "D9", "D16", "D17", "D23"])
	func segmentsMatchAppendixD(vector: String) throws {
		Issue.record("not yet written")
	}

	/// D.2: an empty `G` gives the D.1 commitment; `G = "raae-demo-g"` gives
	/// 2aec8b93…38b8.
	@Test(.disabled("pending: schedule derives raae-04 values"))
	func globalAssociatedDataCommitmentMatchesD2() throws {
		Issue.record("not yet written")
	}

	/// `wireBytes` is the eight raae-04 elements, with `segment_commitment` 0x00
	/// between `snap_id` and `nonce_mode` (45 octets).
	@Test(.disabled("pending: schedule derives raae-04 values"))
	func wireBytesCarrySegmentCommitment() throws {
		Issue.record("not yet written")
	}
}
