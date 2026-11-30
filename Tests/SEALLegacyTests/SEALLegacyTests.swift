import Crypto
import Foundation
import RAAE
import SEALLegacy
import Testing

@testable import SEAL

/// `SEALLegacy` reads and writes the `SEAL-simple` objects shipped clients wrote:
/// ChaCha20-Poly1305 attachments without a prefix, and AES-256-GCM at-rest blobs in
/// version-1 envelopes.
@Suite("SEALLegacy shipped format")
struct SEALLegacyFormatTests {
	/// `draft02Simple` opens each shipped golden object; the AES-256-GCM one also
	/// opens through its envelope.
	@Test(
		.disabled("pending: SEALLegacy reads and writes the shipped format"),
		arguments: ["Draft02GoldenChaCha20Poly1305", "Draft02GoldenAES256GCM"])
	func draft02SimpleOpensShippedGolden(fixture: String) throws {
		Issue.record("not yet written")
	}

	/// `draft02Simple` seals each golden plaintext under its salt to the golden bytes;
	/// the AES-256-GCM envelope prefix is `534541310100000200010001000020`.
	@Test(
		.disabled("pending: SEALLegacy reads and writes the shipped format"),
		arguments: ["Draft02GoldenChaCha20Poly1305", "Draft02GoldenAES256GCM"])
	func draft02SimpleReproducesShippedGolden(fixture: String) throws {
		Issue.record("not yet written")
	}

	/// `parseAcceptingDraft02` returns a working configuration for version 0x01 and
	/// 0x02 envelopes, and rejects any other version.
	@Test(.disabled("pending: SEALLegacy reads and writes the shipped format"))
	func parseAcceptingDraft02ReadsBothVersions() throws {
		Issue.record("not yet written")
	}

	/// A version-2 envelope relabelled 0x01, or a version-1 envelope relabelled 0x02,
	/// fails the commitment check through `parseAcceptingDraft02`.
	@Test(.disabled("pending: SEALLegacy reads and writes the shipped format"))
	func relabelledEnvelopeFailsCommitment() throws {
		Issue.record("not yet written")
	}
}

/// The accepting openers read either revision of a prefix-less `SEAL-simple` object,
/// falling back only on a commitment mismatch.
@Suite("SEALLegacy accepting openers")
struct SEALLegacyAcceptingOpenerTests {
	/// `openAcceptingDraft02` and `startDecryptionAcceptingDraft02` open the shipped
	/// ChaCha20-Poly1305 golden and a current object of the same suite.
	@Test(.disabled("pending: accepting openers read both revisions"))
	func acceptingOpenersReadBothRevisions() throws {
		Issue.record("not yet written")
	}

	/// A wrong key, a wrong `G` or a tampered header throws `commitmentMismatch`; a
	/// truncated object throws the current revision's error without a retry.
	@Test(.disabled("pending: accepting openers read both revisions"))
	func failuresKeepTheirErrors() throws {
		Issue.record("not yet written")
	}

	/// A draft-02 object with a tampered segment throws `AEADError.authenticationFailure`,
	/// not a commitment mismatch.
	@Test(.disabled("pending: accepting openers read both revisions"))
	func tamperedDraft02SegmentFailsAuthentication() throws {
		Issue.record("not yet written")
	}

	/// A `SEAL-RW-v1` or non-`SEAL-simple` receiver throws `invalidProfileTuple`
	/// before any work; a draft-02 receiver opens draft-02 objects only.
	@Test(.disabled("pending: accepting openers read both revisions"))
	func receiverMustBeSealSimple() throws {
		Issue.record("not yet written")
	}
}
