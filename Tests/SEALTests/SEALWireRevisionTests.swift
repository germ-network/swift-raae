import Crypto
import Foundation
import RAAE
import TestSupport
import Testing

@testable import SEAL

/// The engine writes raae-04 objects and version-2 envelopes, and a configuration
/// carrying the draft-02 revision reproduces the shipped format end to end.
@Suite("SEAL wire revisions")
struct SEALWireRevisionTests {
	let simple = try! SEALConfiguration(scheme: .simple, aeadID: 0x0002, kdfID: 0x0001)

	/// A draft-02 configuration seals F.23's plaintext to F.23's stored object, and
	/// opens it.
	@Test func draft02ConfigurationReproducesF23() throws {
		let v = try Vectors.load("F23")
		let stored = Data(Hex.decode(v["stored_object_hex"] as! String))
		let cek = SymmetricKey(data: Hex.decode(v["cek_hex"] as! String))
		let salt = Hex.decode((v["payload_info"] as! [String: Any])["salt_hex"] as! String)
		let legacy = try simple.withWireRevision(.draft02SealSimple)
		#expect(legacy.wireRevision == .draft02SealSimple)
		#expect(legacy.payloadInfo(salt: salt).wireRevision == .draft02SealSimple)

		let plaintext = try legacy.open(stored, cek: cek)
		#expect(plaintext.count == 12)
		let resealed = try legacy.seal(
			plaintext, cek: cek, globalAssociatedData: Data(), salt: salt)
		#expect(resealed == stored)
		// The streaming writer derives the same schedule.
		#expect(
			try legacy.startEncryption(cek: cek).header.payloadInfo.wireBytes.count
				== 44)
	}

	/// Each revision's object fails the other's commitment check.
	@Test func revisionsRejectEachOther() throws {
		let cek = SEALConfiguration.generateCEK()
		let legacy = try simple.withWireRevision(.draft02SealSimple)
		let current = try simple.seal(Data("hello".utf8), cek: cek)
		let old = try legacy.seal(Data("hello".utf8), cek: cek)
		#expect(try simple.open(current, cek: cek) == Data("hello".utf8))
		#expect(try legacy.open(old, cek: cek) == Data("hello".utf8))
		#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
			_ = try legacy.open(current, cek: cek)
		}
		#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
			_ = try simple.open(old, cek: cek)
		}

		// A typed header carries its revision, so it is refused outright by the other
		// revision's configuration rather than reaching the commitment check.
		let currentHeader = try simple.startEncryption(cek: cek).header
		let legacyHeader = try legacy.startEncryption(cek: cek).header
		#expect(throws: SEALError.headerMismatch) {
			_ = try simple.startDecryption(cek: cek, header: legacyHeader)
		}
		#expect(throws: SEALError.headerMismatch) {
			_ = try legacy.startDecryption(cek: cek, header: currentHeader)
		}
		_ = try simple.startDecryption(cek: cek, header: currentHeader)
		_ = try legacy.startDecryption(cek: cek, header: legacyHeader)
	}

	/// `withWireRevision(.draft02SealSimple)` throws for every configuration but the
	/// `SEAL-simple` row, under any cipher suite.
	@Test func draft02RequiresSealSimpleShape() throws {
		for aeadID in [UInt16(0x0001), 0x0002, 0x001D, 0x001F] {
			for kdfID in [UInt16(0x0001), 0x0002, 0x0003] {
				_ = try SEALConfiguration(
					scheme: .simple, aeadID: aeadID, kdfID: kdfID
				)
				.withWireRevision(.draft02SealSimple)
			}
		}
		let others: [SEALConfiguration] = [
			try SEALConfiguration(
				profile: .readOnly, aeadID: 0x0002, kdfID: 1, segmentMax: 16384,
				epochLength: 32),
			try SEALConfiguration(
				profile: .readOnly, aeadID: 0x0002, kdfID: 1, segmentMax: 65536,
				epochLength: 31),
			try SEALConfiguration(scheme: .editable, aeadID: 0x0002, kdfID: 1),
			try SEALConfiguration(scheme: .compact, aeadID: 0x001F, kdfID: 1),
			// Read-write, but matching the row in every other field.
			try SEALConfiguration(
				profile: .readWrite, aeadID: 0x001F, kdfID: 1, segmentMax: 65536,
				epochLength: 32),
		]
		for configuration in others {
			#expect(throws: PayloadSchedule.ScheduleError.self) {
				_ = try configuration.withWireRevision(.draft02SealSimple)
			}
			// The current revision is always available.
			#expect(
				try configuration.withWireRevision(.current).wireRevision
					== .current)
		}
	}

	/// Current envelopes carry version 0x02 and draft-02 ones 0x01; ``SEALEnvelope/parse(_:)``
	/// rejects 0x01 as `unsupportedEnvelopeVersion`.
	@Test func envelopeVersionNamesRevision() throws {
		let cek = SEALConfiguration.generateCEK()
		let legacy = try simple.withWireRevision(.draft02SealSimple)
		#expect(try simple.envelopePrefix[4] == 0x02)
		#expect(try legacy.envelopePrefix[4] == 0x01)
		#expect(SEALEnvelope.currentVersion == 0x02)

		let old = try legacy.sealEnvelope(Data("hello".utf8), cek: cek)
		#expect(throws: SEALError.unsupportedEnvelopeVersion(0x01)) {
			_ = try SEALEnvelope.parse(old)
		}
		let parsed = try SEALEnvelope.parse(old, acceptingDraft02: true)
		#expect(parsed.version == 0x01)
		#expect(parsed.configuration.wireRevision == .draft02SealSimple)
		let current = try simple.sealEnvelope(Data("hello".utf8), cek: cek)
		#expect(
			try SEALEnvelope.parse(current, acceptingDraft02: true).configuration
				.wireRevision
				== .current)
		#expect(
			try SEALEnvelope.parse(simple.sealEnvelope(Data(), cek: cek)).version
				== 0x02)
		// An accepted 0x01 envelope is read under the revision its octet names.
		#expect(
			try parsed.configuration.open(old.dropFirst(15), cek: cek)
				== Data("hello".utf8))
		// A 0x01 prefix on a row the shipped format never covered is refused.
		let small = try SEALConfiguration(
			profile: .readOnly, aeadID: 0x0002, kdfID: 1, segmentMax: 16384,
			epochLength: 32)
		var relabelled = try small.envelopePrefix
		relabelled[relabelled.startIndex + 4] = 0x01
		#expect(throws: PayloadSchedule.ScheduleError.self) {
			_ = try SEALEnvelope.parse(relabelled, acceptingDraft02: true)
		}
	}
}
