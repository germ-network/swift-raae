import Crypto
import TestSupport
import Testing

@testable import RAAE

/// The raae-04 §4.5.3.2 write-once relaxation: derived nonce mode with a non-MRAE AEAD is
/// permitted under the `SEAL-RO-v1` profile only — each segment is encrypted exactly
/// once, so its fixed derived nonce is never reused. Any other protocol ID (including
/// unknown ones) keeps the strict MRAE gate.
@Suite("Write-once profile (SEAL-RO-v1)")
struct WriteOnceProfileTests {
	func makeSchedule(
		protocolID: [UInt8], aeadID: UInt16, segmentMax: UInt32 = 16384,
		epochLength: UInt8 = 0, snapID: UInt16 = SnapID.none
	) throws -> PayloadSchedule {
		// seal-concrete-01 Table 5 requires derived nonce for SEAL-RO-v1.
		let info = PayloadInfo(
			aeadID: aeadID, segmentMax: segmentMax, kdfID: 0x0001, snapID: snapID,
			nonceMode: .derived, epochLength: epochLength,
			salt: [UInt8](repeating: 0x04, count: 32))
		return try PayloadSchedule(
			protocolID: protocolID,
			cek: SymmetricKey(data: [UInt8](repeating: 0xAA, count: 32)),
			payloadInfo: info)
	}

	@Test func derivedNonMRAEAllowedUnderWriteOnce() throws {
		// AES-256-GCM (0x0002) and ChaCha20-Poly1305 (0x001D) are non-MRAE; §4.5.3.2
		// confines them to a write-once or append-only profile in derived mode —
		// SEAL-RO-v1 qualifies.
		for id in [UInt16(0x0002), 0x001D] {
			let schedule = try makeSchedule(
				protocolID: ProtocolID.immutable, aeadID: id)
			#expect(schedule.isWriteOnceProfile)
		}
		// The mutable profile is not write-once (its derived mode still requires MRAE;
		// see SecurityHardeningTests.derivedModeWithNonMRAEIsRejected). RW requires
		// a snapshot authenticator (seal-concrete-01 Table 5).
		let mutableSIV = try makeSchedule(
			protocolID: ProtocolID.mutable, aeadID: 0x001F,
			snapID: SnapID.maskedMultisetHash)
		#expect(!mutableSIV.isWriteOnceProfile)
	}

	@Test func unknownProtocolIDStaysStrict() {
		// An unrecognized protocol ID carries no write-once guarantee, so the strict
		// gate applies: the draft imposes no obligations on custom profiles, and a
		// rewrite under a reused derived nonce would be catastrophic for GCM.
		#expect(throws: PayloadSchedule.ScheduleError.derivedModeRequiresMRAE(0x0002)) {
			_ = try makeSchedule(protocolID: Bytes.ascii("CUSTOM-v1"), aeadID: 0x0002)
		}
	}

	@Test func rawStaticRefusesUnmeteredWriteOnceEncryption() throws {
		// §4.5.3.2 licenses derived + non-MRAE only under a one-encryption-per-segment
		// discipline; the unmetered static cannot uphold it, so it refuses and steers
		// to the SEAL writer (round-trip covered in SEALTests). Decryption is
		// unaffected (no nonce-reuse hazard).
		let schedule = try makeSchedule(protocolID: ProtocolID.immutable, aeadID: 0x0002)
		#expect(throws: Segment.SegmentError.writeOnceRequiresMeteredEncryptor) {
			_ = try Segment.encryptDerived(
				schedule: schedule,
				position: SegmentPosition(index: 0, isFinal: true),
				associatedData: [], plaintext: [1, 2, 3])
		}
		// An MRAE AEAD stays available unmetered, write-once or not: the synthetic IV
		// bounds nonce reuse, so the pairing never depends on the metered discipline.
		let siv = try makeSchedule(protocolID: ProtocolID.immutable, aeadID: 0x001F)
		_ = try Segment.encryptDerived(
			schedule: siv, position: SegmentPosition(index: 0, isFinal: true),
			associatedData: [], plaintext: [1, 2, 3])
	}

	/// KAT pinning the SEAL-RO-v1 schedule bytes to seal-concrete-01 Appendix D.23
	/// (CEK 32×0xAA, salt 32×0x04, AES-256-GCM, HKDF-SHA-256, derived mode,
	/// `snap_id 0x0000`, `segment_max` 65536, epoch_length 32, G empty), guarding the
	/// profile-string, snap_id and G plumbing.
	@Test func writeOnceScheduleKAT() throws {
		let schedule = try makeSchedule(
			protocolID: ProtocolID.immutable, aeadID: 0x0002, segmentMax: 65536,
			epochLength: 32)
		#expect(
			Hex.encode(schedule.commitment)
				== "50e2ed8d8211bc77be4a9c48fc39b7c208f2a7f7248dc13767024999a0ec760b"
		)
		#expect(
			keyHex(schedule.payloadKey)
				== "b03d7bedadce359c341811ee803a188777070819d75e287eff5efd785f774654"
		)
		#expect(keyHex(schedule.nonceBase!) == "42ccc572f4d26f10705d3604")
		#expect(
			keyHex(schedule.segmentKey(index: 0))
				== "d01604cc3ad94b9a8bae8b25d506862337d97cbf072e29a7d13caa5879feac26"
		)
		#expect(
			Hex.encode(
				try Segment.derivedNonce(
					nonceBase: schedule.nonceBase!,
					position: .init(index: 0, isFinal: true)))
				== "42ccc572f4d26f10705d3605")
	}
}
