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
	@Test(arguments: ["Draft02GoldenChaCha20Poly1305", "Draft02GoldenAES256GCM"])
	func draft02SimpleOpensShippedGolden(fixture: String) throws {
		let golden = try Golden(fixture)
		let configuration = try SEALConfiguration.draft02Simple(
			aeadID: golden.aeadID, kdfID: golden.kdfID)
		#expect(
			try configuration.open(
				golden.object, cek: golden.cek,
				globalAssociatedData: golden.associatedData)
				== golden.plaintext)

		guard let prefix = golden.envelopePrefix else { return }
		let envelope = prefix + golden.object
		let parsed = try SEALEnvelope.parseAcceptingDraft02(envelope)
		#expect(parsed.version == 0x01)
		#expect(
			try parsed.configuration.open(
				envelope.dropFirst(parsed.objectOffset), cek: golden.cek,
				globalAssociatedData: golden.associatedData) == golden.plaintext)
	}

	/// `draft02Simple` seals each golden plaintext under its salt to the golden bytes;
	/// the AES-256-GCM envelope prefix is `534541310100000200010001000020`.
	@Test(arguments: ["Draft02GoldenChaCha20Poly1305", "Draft02GoldenAES256GCM"])
	func draft02SimpleReproducesShippedGolden(fixture: String) throws {
		let golden = try Golden(fixture)
		let configuration = try SEALConfiguration.draft02Simple(
			aeadID: golden.aeadID, kdfID: golden.kdfID)
		let sealed = try configuration.seal(
			golden.plaintext, cek: golden.cek,
			globalAssociatedData: golden.associatedData,
			salt: golden.salt)
		#expect(sealed == golden.object)

		guard let prefix = golden.envelopePrefix else { return }
		#expect(
			Hex.encode(Array(try configuration.envelopePrefix))
				== Hex.encode(Array(prefix)))
		#expect(Hex.encode(Array(prefix)) == "534541310100000200010001000020")
		#expect(
			try configuration.sealEnvelope(
				golden.plaintext, cek: golden.cek,
				globalAssociatedData: golden.associatedData, salt: golden.salt)
				== prefix + golden.object)
	}

	/// `parseAcceptingDraft02` returns a working configuration for version 0x01 and
	/// 0x02 envelopes, and rejects any other version.
	@Test func parseAcceptingDraft02ReadsBothVersions() throws {
		let cek = SEALConfiguration.generateCEK()
		let message = Data("both versions".utf8)
		let legacy = try SEALConfiguration.draft02Simple(aeadID: 0x0002, kdfID: 0x0001)
		let current = try SEALConfiguration(scheme: .simple, aeadID: 0x0002, kdfID: 0x0001)

		let old = try legacy.sealEnvelope(message, cek: cek)
		let new = try current.sealEnvelope(message, cek: cek)
		for (bytes, version) in [(old, UInt8(0x01)), (new, 0x02)] {
			let parsed = try SEALEnvelope.parseAcceptingDraft02(bytes)
			#expect(parsed.version == version)
			#expect(
				try parsed.configuration.open(
					bytes.dropFirst(parsed.objectOffset), cek: cek) == message)
		}
		for version in [UInt8(0x00), 0x03, 0xFF] {
			var relabelled = old
			relabelled[relabelled.startIndex + 4] = version
			#expect(throws: SEALError.unsupportedEnvelopeVersion(version)) {
				_ = try SEALEnvelope.parseAcceptingDraft02(relabelled)
			}
		}
	}

	/// A version-2 envelope relabelled 0x01, or a version-1 envelope relabelled 0x02,
	/// fails the commitment check through `parseAcceptingDraft02`.
	@Test func relabelledEnvelopeFailsCommitment() throws {
		let cek = SEALConfiguration.generateCEK()
		let message = Data("relabelled".utf8)
		let legacy = try SEALConfiguration.draft02Simple(aeadID: 0x0002, kdfID: 0x0001)
		let current = try SEALConfiguration(scheme: .simple, aeadID: 0x0002, kdfID: 0x0001)
		for (envelope, label) in [
			(try current.sealEnvelope(message, cek: cek), UInt8(0x01)),
			(try legacy.sealEnvelope(message, cek: cek), 0x02),
		] {
			var relabelled = envelope
			relabelled[relabelled.startIndex + 4] = label
			let parsed = try SEALEnvelope.parseAcceptingDraft02(relabelled)
			#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
				_ = try parsed.configuration.open(
					relabelled.dropFirst(parsed.objectOffset), cek: cek)
			}
		}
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
