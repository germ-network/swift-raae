import Crypto
import TestSupport
import Testing

@testable import RAAE

/// The span-based and array-based paths must agree byte-for-byte — the custody change
/// moves *where* a secret lives (KDF framing tail, accumulator XOR), never what the
/// derivation computes. `forceArrayPath` selects the array path at every decision
/// point, so one process can diff the two against each other and against the
/// published Appendix D bytes.
///
/// `.serialized`: the seam is process-global.
@Suite("Array path vs span path equivalence", .serialized)
struct PathEquivalenceTests {
	/// D.1 (`SEAL-RW-v1`, random nonce, AES-256-GCM) inputs.
	func d1() throws -> (info: PayloadInfo, cek: SymmetricKey, seg: [String: Any]) {
		let v = try Vectors.load("D1")
		return (
			Vectors.payloadInfo(from: v),
			SymmetricKey(data: Hex.decode(v["cek_hex"] as! String)),
			Vectors.segments(from: v)[0]
		)
	}

	@Test func scheduleMatchesD1OnBothPaths() throws {
		let (info, cek, _) = try d1()
		let v = try Vectors.load("D1")
		let published = v["schedule"] as! [String: Any]

		// `defer` so a throw mid-test cannot leave the process-global seam flipped and
		// silently downgrade every later test to the array path.
		defer { forceArrayPath = false }
		for useArrayPath in [false, true] {
			forceArrayPath = useArrayPath
			let schedule = try PayloadSchedule(
				protocolID: ProtocolID.mutable, cek: cek, payloadInfo: info)
			#expect(
				Hex.encode(schedule.commitment) == published["commitment_hex"]
					as! String)
			#expect(
				keyHex(schedule.payloadKey) == published["payload_key_hex"]
					as! String)
			#expect(keyHex(schedule.snapKey) == published["snap_key_hex"] as! String)
		}
	}

	@Test func randomModeSegmentAgreesAcrossPaths() throws {
		let (info, cek, seg) = try d1()
		let nonce = Hex.decode(seg["nonce_hex"] as! String)
		let isFinal = (seg["is_final"] as! Int) == 1
		let published =
			Hex.decode(seg["ciphertext_hex"] as! String)
			+ Hex.decode(seg["tag_hex"] as! String)

		func decryptThenReencrypt() throws -> (plaintext: [UInt8], ciphertext: [UInt8]) {
			let schedule = try PayloadSchedule(
				protocolID: ProtocolID.mutable, cek: cek, payloadInfo: info)
			let position = SegmentPosition(index: 0, isFinal: isFinal)
			let plaintext = try Segment.decryptRandom(
				schedule: schedule, position: position, associatedData: [],
				nonce: nonce, ciphertext: published)
			let reencrypted = try Segment.encryptRandom(
				schedule: schedule, position: position, associatedData: [],
				plaintext: plaintext, nonce: nonce
			).ciphertext
			return (plaintext, reencrypted)
		}

		defer { forceArrayPath = false }
		forceArrayPath = false
		let span = try decryptThenReencrypt()
		forceArrayPath = true
		let array = try decryptThenReencrypt()

		#expect(span.plaintext == array.plaintext)
		#expect(span.ciphertext == array.ciphertext)
		#expect(span.ciphertext == published)
	}

	@Test func derivedModeScheduleAndSegmentAgreeAcrossPaths() throws {
		// Derived + MRAE (`SEAL-compact`-shaped): exercises `nonce_base` derivation.
		let info = PayloadInfo(
			aeadID: 0x001F, segmentMax: 16384, kdfID: 0x0001,
			snapID: SnapID.maskedMultisetHash, nonceMode: .derived, epochLength: 16,
			salt: [UInt8](repeating: 0x03, count: 32))
		let cek = SymmetricKey(data: [UInt8](repeating: 0x11, count: 32))
		let plaintext = [UInt8](repeating: 0x5A, count: 64)

		func deriveAndEncrypt() throws -> (commitment: [UInt8], key: String, ct: [UInt8]) {
			let schedule = try PayloadSchedule(
				protocolID: ProtocolID.mutable, cek: cek, payloadInfo: info)
			let ct = try Segment.encryptDerivedUnmetered(
				schedule: schedule,
				position: SegmentPosition(index: 3, isFinal: true),
				associatedData: [], plaintext: plaintext)
			return (schedule.commitment, keyHex(schedule.nonceBase!), ct)
		}

		defer { forceArrayPath = false }
		forceArrayPath = false
		let span = try deriveAndEncrypt()
		forceArrayPath = true
		let array = try deriveAndEncrypt()

		#expect(span.commitment == array.commitment)
		#expect(span.key == array.key)
		#expect(span.ct == array.ct)
	}

	#if !canImport(CryptoKit)
		/// Off Apple platforms the zeroizing framing must be compiled in. If the span
		/// gate ever evaluates false here, this stops compiling instead of every path
		/// silently falling back to heap framing.
		@Test func zeroizingFramingIsCompiledWithoutCryptoKit() {
			let ikm: [UInt8] = [0xAA, 0xBB, 0xCC]
			let framed = HKDFKeyDerivation<SHA256>.zeroizingExtractInput(
				prefix: [0x01, 0x02], ikmByteCount: ikm.count,
				ikm: SymmetricKey(data: ikm))
			#expect(
				framed.withUnsafeBytes { Array($0) } == [0x01, 0x02, 0x00, 0x03]
					+ ikm)
		}
	#endif
}
