import Crypto
import TestSupport
import Testing

@testable import RAAE

/// The package-only draft-02 revision derives exactly what shipped clients derived,
/// and only for the shipped `SEAL-simple` tuple.
@Suite("draft-02 SEAL-simple schedule")
struct Draft02ScheduleTests {
	/// Under `.draft02SealSimple` the F.23 vector's commitment, payload_key,
	/// nonce_base, nonce, ciphertext and tag are reproduced.
	@Test func draft02RevisionReproducesF23() throws {
		let v = try Vectors.load("F23")
		let info = Vectors.payloadInfo(from: v)
		#expect(info.wireRevision == .draft02SealSimple)
		#expect(info.wireBytes.count == 44)
		let schedule = try Vectors.schedule(from: v)
		let expected = v["schedule"] as! [String: Any]
		#expect(Hex.encode(schedule.commitment) == expected["commitment_hex"] as? String)
		#expect(keyHex(schedule.payloadKey) == expected["payload_key_hex"] as? String)
		#expect(keyHex(schedule.nonceBase!) == expected["nonce_base_hex"] as? String)

		let seg = Vectors.segments(from: v)[0]
		let position = SegmentPosition(index: 0, isFinal: true)
		let nonce = try Segment.derivedNonce(
			nonceBase: schedule.nonceBase!, position: position)
		#expect(Hex.encode(nonce) == seg["nonce_hex"] as? String)
		let ctTag = Vectors.ciphertextWithTag(seg)
		let plaintext = try Segment.decryptDerived(
			schedule: schedule, position: position, associatedData: [],
			ciphertext: ctTag)
		let reencrypted = try Segment.encryptDerivedUnmetered(
			schedule: schedule, position: position, associatedData: [],
			plaintext: plaintext)
		#expect(Hex.encode(reencrypted) == Hex.encode(ctTag))
	}

	/// `.draft02SealSimple` is refused for anything but the `SEAL-simple` row:
	/// `SEAL-RO-v1`, 65536, derived nonce, epoch_length 32, `snap_id 0x0000`.
	@Test func draft02RevisionRejectsOtherTuples() throws {
		let v = try Vectors.load("F23")
		let cek = SymmetricKey(data: Hex.decode(v["cek_hex"] as! String))
		let base = Vectors.payloadInfo(from: v)
		func rejected(
			_ mutate: (inout PayloadInfo) -> Void,
			protocolID: [UInt8] = ProtocolID.immutable
		) -> Bool {
			var info = base
			mutate(&info)
			return
				(try? PayloadSchedule(
					protocolID: protocolID, cek: cek, payloadInfo: info))
				== nil
		}
		#expect(!rejected { _ in })
		#expect(rejected({ _ in }, protocolID: ProtocolID.mutable))
		for mutate: (inout PayloadInfo) -> Void in [
			{ $0.segmentMax = 16384 }, { $0.epochLength = 31 },
		] {
			var info = base
			mutate(&info)
			#expect(
				throws: PayloadSchedule.ScheduleError.invalidProfileTuple(
					nonceMode: .derived, snapID: SnapID.none)
			) {
				_ = try PayloadSchedule(
					protocolID: ProtocolID.immutable, cek: cek,
					payloadInfo: info)
			}
		}
		#expect(rejected { $0.snapID = SnapID.maskedMultisetHash })
		#expect(rejected { $0.nonceMode = .random })
		// An unknown protocol ID is refused even with an MRAE suite, which the strict
		// derived-mode gate would otherwise admit.
		#expect(
			throws: PayloadSchedule.ScheduleError.invalidProfileTuple(
				nonceMode: .derived, snapID: SnapID.none)
		) {
			var info = base
			info.aeadID = 0x001F
			_ = try PayloadSchedule(
				protocolID: Array("X-RO-v1".utf8), cek: cek, payloadInfo: info)
		}
		#expect(
			throws: PayloadSchedule.ScheduleError.invalidProfileTuple(
				nonceMode: .derived, snapID: SnapID.maskedMultisetHash)
		) {
			var info = base
			info.snapID = SnapID.maskedMultisetHash
			_ = try PayloadSchedule(
				protocolID: ProtocolID.immutable, cek: cek, payloadInfo: info)
		}
	}

	/// The same CEK, salt and parameters give different commitments and payload keys
	/// under the two revisions, so neither opens the other's objects.
	@Test func revisionsDeriveDistinctSchedules() throws {
		let v = try Vectors.load("F23")
		let cek = SymmetricKey(data: Hex.decode(v["cek_hex"] as! String))
		let legacy = Vectors.payloadInfo(from: v)
		var current = legacy
		current.wireRevision = .current
		let old = try PayloadSchedule(
			protocolID: ProtocolID.immutable, cek: cek, payloadInfo: legacy)
		let new = try PayloadSchedule(
			protocolID: ProtocolID.immutable, cek: cek, payloadInfo: current)
		#expect(old.commitment != new.commitment)
		#expect(keyHex(old.payloadKey) != keyHex(new.payloadKey))
		#expect(keyHex(old.nonceBase!) != keyHex(new.nonceBase!))
		#expect(legacy != current)
		#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
			_ = try PayloadSchedule.startDecrypt(
				protocolID: ProtocolID.immutable, cek: cek, payloadInfo: current,
				publishedCommitment: old.commitment)
		}
	}
}
