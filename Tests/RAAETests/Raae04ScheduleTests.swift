import Crypto
import TestSupport
import Testing

@testable import RAAE

/// The key schedule and segment layer reproduce draft-sullivan-seal-concrete-01
/// Appendix D, whose `payload_info` carries `segment_commitment` and whose
/// snapshot key uses the label "snap_key".
@Suite("raae-04 key schedule")
struct Raae04ScheduleTests {
	/// commitment, payload_key, snap_key and (derived mode) nonce_base match the vector.
	@Test(arguments: ["D1", "D5", "D9", "D16", "D17", "D23"])
	func scheduleMatchesAppendixD(vector: String) throws {
		let v = try Vectors.load(vector)
		let schedule = try Vectors.schedule(from: v)
		let expected = v["schedule"] as! [String: Any]
		#expect(Hex.encode(schedule.commitment) == expected["commitment_hex"] as? String)
		#expect(keyHex(schedule.payloadKey) == expected["payload_key_hex"] as? String)
		if let snapKey = expected["snap_key_hex"] as? String {
			#expect(keyHex(schedule.snapKey) == snapKey)
		}
		if let nonceBase = expected["nonce_base_hex"] as? String {
			#expect(keyHex(schedule.nonceBase!) == nonceBase)
		} else {
			#expect(schedule.nonceBase == nil)
		}
	}

	/// Every segment's key, nonce, AAD, ciphertext and tag match the vector, in both
	/// the encrypt and decrypt directions.
	@Test(arguments: ["D1", "D5", "D9", "D16", "D17", "D23"])
	func segmentsMatchAppendixD(vector: String) throws {
		let v = try Vectors.load(vector)
		let schedule = try Vectors.schedule(from: v)
		let derived = schedule.payloadInfo.nonceMode == .derived
		for seg in Vectors.segments(from: v) {
			let index = UInt64(seg["index"] as! Int)
			let position = SegmentPosition(
				index: index, isFinal: (seg["is_final"] as! Int) == 1)
			let ctTag = Vectors.ciphertextWithTag(seg)
			let aad =
				derived
				? Segment.aadDerivedMode(associatedData: [], kdf: schedule.kdf)
				: Segment.aadRandomMode(
					position: position, associatedData: [], kdf: schedule.kdf)
			#expect(Hex.encode(aad) == seg["segment_aad_hex"] as? String)
			#expect(
				keyHex(schedule.segmentKey(index: index)) == seg["segment_key_hex"]
					as? String)

			let nonce: [UInt8]
			let plaintext: [UInt8]
			let reencrypted: [UInt8]
			if derived {
				nonce = try Segment.derivedNonce(
					nonceBase: schedule.nonceBase!, position: position)
				plaintext = try Segment.decryptDerived(
					schedule: schedule, position: position, associatedData: [],
					ciphertext: ctTag)
				reencrypted = try Segment.encryptDerivedUnmetered(
					schedule: schedule, position: position, associatedData: [],
					plaintext: plaintext)
			} else {
				nonce = Hex.decode(seg["nonce_hex"] as! String)
				plaintext = try Segment.decryptRandom(
					schedule: schedule, position: position, associatedData: [],
					nonce: nonce, ciphertext: ctTag)
				reencrypted = try Segment.encryptRandom(
					schedule: schedule, position: position, associatedData: [],
					plaintext: plaintext, nonce: nonce
				).ciphertext
			}
			#expect(Hex.encode(nonce) == seg["nonce_hex"] as? String)
			#expect(Hex.encode(reencrypted) == Hex.encode(ctTag))
		}

		// D.16.1 and D.17.1 also rewrite segment 0.
		guard let rewrite = v["rewrite_segment_0"] as? [String: Any] else { return }
		let position = SegmentPosition(
			index: 0, isFinal: (rewrite["is_final"] as! Int) == 1)
		let plaintext = Hex.decode(rewrite["new_plaintext_hex"] as! String)
		let expected =
			Hex.decode(rewrite["new_ciphertext_hex"] as! String)
			+ Hex.decode(rewrite["new_tag_hex"] as! String)
		let ciphertext: [UInt8]
		if derived {
			ciphertext = try Segment.encryptDerivedUnmetered(
				schedule: schedule, position: position, associatedData: [],
				plaintext: plaintext)
		} else {
			ciphertext = try Segment.encryptRandom(
				schedule: schedule, position: position, associatedData: [],
				plaintext: plaintext,
				nonce: Hex.decode(rewrite["new_nonce_hex"] as! String)
			).ciphertext
		}
		#expect(Hex.encode(ciphertext) == Hex.encode(expected))
	}

	/// D.2: an empty `G` gives the D.1 commitment; `G = "raae-demo-g"` gives
	/// 2aec8b93…38b8.
	@Test func globalAssociatedDataCommitmentMatchesD2() throws {
		let v = try Vectors.load("D1")
		let cek = SymmetricKey(data: Hex.decode(v["cek_hex"] as! String))
		let info = Vectors.payloadInfo(from: v)
		let empty = try PayloadSchedule(
			protocolID: ProtocolID.mutable, cek: cek, payloadInfo: info)
		#expect(
			Hex.encode(empty.commitment)
				== "7706d3f4915f89991e9ed1028bca9a531645cc94f640b9f1078da70ff67222bd"
		)

		let g = Array("raae-demo-g".utf8)
		#expect(Hex.encode(g) == "726161652d64656d6f2d67")
		let withG = try PayloadSchedule(
			protocolID: ProtocolID.mutable, cek: cek, payloadInfo: info,
			globalAssociatedData: g)
		#expect(
			Hex.encode(withG.commitment)
				== "2aec8b93474daee9d26265c85a8d43493b9dfd23d915cf411d521abf2b5738b8"
		)
		// G binds only the commitment.
		#expect(keyHex(withG.payloadKey) == keyHex(empty.payloadKey))
		#expect(keyHex(withG.snapKey) == keyHex(empty.snapKey))
	}

	/// `wireBytes` is the eight raae-04 elements, with `segment_commitment` 0x00
	/// between `snap_id` and `nonce_mode` (45 octets).
	@Test func wireBytesCarrySegmentCommitment() throws {
		// D.23 is derived mode, so `nonce_mode` is 0x01 and cannot be mistaken for the
		// 0x00 `segment_commitment` that precedes it.
		let info = Vectors.payloadInfo(from: try Vectors.load("D23"))
		var expected: [UInt8] = [
			0x00, 0x02,  // aead_id
			0x00, 0x01, 0x00, 0x00,  // segment_max 65536
			0x00, 0x01,  // kdf_id
			0x00, 0x00,  // snap_id
			0x00,  // segment_commitment
			0x01,  // nonce_mode derived
			32,  // epoch_length
		]
		expected += [UInt8](repeating: 0x04, count: 32)  // salt
		#expect(info.wireBytes == expected)
		#expect(info.wireBytes.count == 45)
		#expect(info.kdfInfoElements.count == 8)
		#expect(info.kdfInfoElements[4] == [0x00])
		#expect(info.kdfInfoElements[5] == [0x01])
	}
}
