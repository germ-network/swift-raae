import Crypto
import Testing

@testable import RAAE

/// The schedule's profile tuple rules follow draft-sullivan-seal-concrete-01
/// Table 5.
@Suite("profile admission (seal-concrete-01)")
struct ProfileRulesTests {
	/// `SEAL-RO-v1` admits the masked multiset hash as well as no authenticator.
	@Test func readOnlyAdmitsMaskedMultisetHash() throws {
		let cek = SymmetricKey(data: [UInt8](repeating: 0xAA, count: 32))
		for aeadID in [UInt16(0x0002), 0x001F] {
			for snapID in [SnapID.none, SnapID.maskedMultisetHash] {
				let info = PayloadInfo(
					aeadID: aeadID, segmentMax: 16384, kdfID: 0x0001,
					snapID: snapID,
					nonceMode: .derived, epochLength: 16,
					salt: [UInt8](repeating: 0x04, count: 32))
				_ = try PayloadSchedule(
					protocolID: ProtocolID.immutable, cek: cek,
					payloadInfo: info)
			}
		}
		// The relaxation is about snap_id only: a random nonce is still refused.
		var random = PayloadInfo(
			aeadID: 0x0002, segmentMax: 16384, kdfID: 0x0001,
			snapID: SnapID.maskedMultisetHash, nonceMode: .random, epochLength: 16,
			salt: [UInt8](repeating: 0x04, count: 32))
		#expect(
			throws: PayloadSchedule.ScheduleError.invalidProfileTuple(
				nonceMode: .random, snapID: SnapID.maskedMultisetHash)
		) {
			_ = try PayloadSchedule(
				protocolID: ProtocolID.immutable, cek: cek, payloadInfo: random)
		}
		// Unknown snap_ids stay rejected.
		random.nonceMode = .derived
		random.snapID = 0x0002
		#expect(throws: PayloadSchedule.ScheduleError.unsupportedSnapID(0x0002)) {
			_ = try PayloadSchedule(
				protocolID: ProtocolID.immutable, cek: cek, payloadInfo: random)
		}
	}

	/// `SEAL-AO-v1` is not implemented, so the schedule rejects it for every tuple
	/// rather than half-validating it as an unknown protocol ID.
	@Test func appendOnlyIsRejected() throws {
		let cek = SymmetricKey(data: [UInt8](repeating: 0xAA, count: 32))
		let id = Array("SEAL-AO-v1".utf8)
		#expect(id == ProtocolID.appendOnly)
		for mode in [PayloadInfo.NonceMode.random, .derived] {
			for snapID in [SnapID.none, SnapID.maskedMultisetHash] {
				let info = PayloadInfo(
					aeadID: 0x001F, segmentMax: 16384, kdfID: 0x0001,
					snapID: snapID,
					nonceMode: mode, epochLength: 16,
					salt: [UInt8](repeating: 0x04, count: 32))
				#expect(
					throws: PayloadSchedule.ScheduleError.unsupportedProtocolID(
						id)
				) {
					_ = try PayloadSchedule(
						protocolID: id, cek: cek, payloadInfo: info)
				}
				#expect(
					throws: PayloadSchedule.ScheduleError.unsupportedProtocolID(
						id)
				) {
					_ = try PayloadSchedule.startDecrypt(
						protocolID: id, cek: cek, payloadInfo: info,
						publishedCommitment: [UInt8](
							repeating: 0, count: 32))
				}
			}
		}
	}
}
