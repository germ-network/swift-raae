import Crypto
import Foundation
import RAAE
import SEALDraft02
import TestSupport
import Testing

@testable import SEAL

/// `SEALDraft02` reads and writes the `SEAL-simple` objects shipped clients wrote:
/// ChaCha20-Poly1305 attachments without a prefix, and AES-256-GCM at-rest blobs in
/// version-1 envelopes.
@Suite("SEALDraft02 shipped format")
struct SEALDraft02FormatTests {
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
@Suite("SEALDraft02 accepting openers")
struct SEALDraft02AcceptingOpenerTests {
	func receiver(_ golden: Golden) throws -> SEALConfiguration {
		try SEALConfiguration(scheme: .simple, aeadID: golden.aeadID, kdfID: golden.kdfID)
	}

	/// `openAcceptingDraft02` and `startDecryptionAcceptingDraft02` open the shipped
	/// ChaCha20-Poly1305 golden and a current object of the same suite.
	@Test func acceptingOpenersReadBothRevisions() throws {
		let golden = try Golden("Draft02GoldenChaCha20Poly1305")
		let current = try receiver(golden)
		let header = golden.object.prefix(current.headerByteCount)

		#expect(
			try current.openAcceptingDraft02(
				golden.object, cek: golden.cek,
				globalAssociatedData: golden.associatedData)
				== golden.plaintext)
		let legacyReader = try current.startDecryptionAcceptingDraft02(
			cek: golden.cek, headerBlock: header,
			globalAssociatedData: golden.associatedData)
		#expect(legacyReader.configuration.wireRevision == .draft02SealSimple)

		let message = Data("written by a current client".utf8)
		let object = try current.seal(
			message, cek: golden.cek, globalAssociatedData: golden.associatedData)
		#expect(
			try current.openAcceptingDraft02(
				object, cek: golden.cek, globalAssociatedData: golden.associatedData
			)
				== message)
		let currentReader = try current.startDecryptionAcceptingDraft02(
			cek: golden.cek, headerBlock: object.prefix(current.headerByteCount),
			globalAssociatedData: golden.associatedData)
		#expect(currentReader.configuration.wireRevision == .current)
	}

	/// A wrong key, a wrong `G` or a tampered header throws `commitmentMismatch`; a
	/// truncated object throws the current revision's error without a retry.
	@Test func failuresKeepTheirErrors() throws {
		let golden = try Golden("Draft02GoldenChaCha20Poly1305")
		let current = try receiver(golden)
		let wrongKey = SEALConfiguration.generateCEK()
		for object in [
			golden.object,
			try current.seal(
				Data("x".utf8), cek: golden.cek,
				globalAssociatedData: golden.associatedData),
		] {
			#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
				_ = try current.openAcceptingDraft02(
					object, cek: wrongKey,
					globalAssociatedData: golden.associatedData)
			}
			#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
				_ = try current.openAcceptingDraft02(
					object, cek: golden.cek,
					globalAssociatedData: Data("other".utf8))
			}
			var tampered = object
			tampered[tampered.startIndex + 40] ^= 0x01
			#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
				_ = try current.openAcceptingDraft02(
					tampered, cek: golden.cek,
					globalAssociatedData: golden.associatedData)
			}
		}

		let truncated = golden.object.prefix(current.headerByteCount - 1)
		#expect(
			throws: SEALError.truncatedHeaderBlock(
				byteCount: truncated.count, required: current.headerByteCount)
		) {
			_ = try current.openAcceptingDraft02(
				truncated, cek: golden.cek,
				globalAssociatedData: golden.associatedData)
		}
		#expect(throws: SEALError.emptyImmutableObject) {
			_ = try current.openAcceptingDraft02(
				golden.object.prefix(current.headerByteCount), cek: golden.cek,
				globalAssociatedData: golden.associatedData)
		}
	}

	/// A tampered segment of a draft-02 or a current object throws
	/// `AEADError.authenticationFailure`, not a commitment mismatch.
	@Test func tamperedDraft02SegmentFailsAuthentication() throws {
		let golden = try Golden("Draft02GoldenChaCha20Poly1305")
		let current = try receiver(golden)
		// The commitment matched in each case, so there is no second attempt to turn
		// the failure into a commitment mismatch.
		let sealed = try current.seal(
			Data("tamper".utf8), cek: golden.cek,
			globalAssociatedData: golden.associatedData)
		for object in [golden.object, sealed] {
			var tampered = object
			tampered[tampered.startIndex + current.headerByteCount + 5] ^= 0x01
			#expect(throws: AEADError.authenticationFailure) {
				_ = try current.openAcceptingDraft02(
					tampered, cek: golden.cek,
					globalAssociatedData: golden.associatedData)
			}
		}
	}

	/// A `SEAL-RW-v1` or non-`SEAL-simple` receiver throws `invalidProfileTuple`
	/// before any work; a draft-02 receiver opens draft-02 objects only.
	@Test func receiverMustBeSealSimple() throws {
		let golden = try Golden("Draft02GoldenChaCha20Poly1305")
		let receivers: [(SEALConfiguration, PayloadSchedule.ScheduleError)] = [
			(
				try SEALConfiguration(scheme: .editable, aeadID: 0x001D, kdfID: 1),
				.invalidProfileTuple(
					nonceMode: .random, snapID: SnapID.maskedMultisetHash)
			),
			(
				try SEALConfiguration(
					profile: .readOnly, aeadID: 0x001D, kdfID: 1,
					segmentMax: 16384,
					epochLength: 32),
				.invalidProfileTuple(nonceMode: .derived, snapID: SnapID.none)
			),
			(
				try SEALConfiguration(
					profile: .readOnly, aeadID: 0x001D, kdfID: 1,
					segmentMax: 65536,
					epochLength: 31),
				.invalidProfileTuple(nonceMode: .derived, snapID: SnapID.none)
			),
		]
		for (receiver, expected) in receivers {
			// Empty input would fail with a truncation error if any work ran first.
			#expect(throws: expected) {
				_ = try receiver.openAcceptingDraft02(Data(), cek: golden.cek)
			}
			#expect(throws: expected) {
				_ = try receiver.startDecryptionAcceptingDraft02(
					cek: golden.cek, headerBlock: Data())
			}
		}

		let legacy = try SEALConfiguration.draft02Simple(
			aeadID: golden.aeadID, kdfID: golden.kdfID)
		#expect(
			try legacy.openAcceptingDraft02(
				golden.object, cek: golden.cek,
				globalAssociatedData: golden.associatedData)
				== golden.plaintext)
		let current = try receiver(golden).seal(
			Data("current".utf8), cek: golden.cek,
			globalAssociatedData: golden.associatedData)
		#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
			_ = try legacy.openAcceptingDraft02(
				current, cek: golden.cek,
				globalAssociatedData: golden.associatedData)
		}
	}
}
