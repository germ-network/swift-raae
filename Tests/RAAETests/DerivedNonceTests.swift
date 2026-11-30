import Crypto
import Foundation
import SecretBytes
import TestSupport
import Testing

@testable import RAAE

@Suite("Epoch grouping")
struct EpochGroupingTests {
	/// Segments within one epoch share a segment key; the next epoch starts a new one.
	/// D.9 has epoch_length 16, so indices 0 and 1 share epoch 0 and 65536 is epoch 1.
	@Test func epochKeyGroupingMatchesEpochLength() throws {
		let schedule = try Vectors.schedule(from: try Vectors.load("D9"))
		#expect(schedule.segmentKey(index: 0) == schedule.segmentKey(index: 1))
		#expect(schedule.segmentKey(index: 0) != schedule.segmentKey(index: 1 << 16))
	}
}

@Suite("Derived nonce mode (raae-04 §4.5.3)")
struct DerivedNonceTests {
	/// `nonce(i) = nonce_base XOR ((i<<1)|is_final)` in the low octets.
	@Test func derivedNonceFormula() throws {
		let base = try SecretBytes(bytes: [UInt8](repeating: 0, count: 12))
		// i=0, is_final=1 → value 1 → last octet 0x01.
		let n0 = try Segment.derivedNonce(
			nonceBase: base, position: .init(index: 0, isFinal: true))
		#expect(n0 == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
		// i=1, is_final=0 → value 2 → last octet 0x02.
		let n1 = try Segment.derivedNonce(
			nonceBase: base, position: .init(index: 1, isFinal: false))
		#expect(n1 == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
		// XOR into a non-zero base flips only the low octets.
		let base2 = try SecretBytes(bytes: [UInt8](repeating: 0xFF, count: 12))
		let n2 = try Segment.derivedNonce(
			nonceBase: base2, position: .init(index: 0, isFinal: true))
		#expect(Array(n2.prefix(11)) == [UInt8](repeating: 0xFF, count: 11))
		#expect(n2.last == 0xFE)
	}

	@Test func nonceTooShortThrows() {
		#expect(throws: Segment.SegmentError.self) {
			try Segment.derivedNonce(
				nonceBase: try SecretBytes(bytes: [0, 0, 0, 0]),
				position: .init(index: 0, isFinal: true))
		}
	}

	/// Derived-mode round-trip with AES-256-GCM-SIV (an MRAE suite, as the schedule now
	/// requires for derived mode). Distinct positions get distinct nonces, so this is
	/// also a self-consistency check on key/nonce/AAD derivation.
	@Test func derivedModeRoundTrips() throws {
		var info = Vectors.payloadInfo(from: try Vectors.load("D9"))
		info.nonceMode = .derived
		info.aeadID = 0x001F  // AES-256-GCM-SIV (MRAE)
		let schedule = try PayloadSchedule(
			protocolID: ProtocolID.mutable,
			cek: SymmetricKey(data: [UInt8](repeating: 0xAA, count: 32)),
			payloadInfo: info)
		#expect(schedule.nonceBase != nil)

		for (index, isFinal) in [(UInt64(0), false), (UInt64(1), true), (UInt64(5), false)]
		{
			let pos = SegmentPosition(index: index, isFinal: isFinal)
			let pt = Array("derived-mode segment \(index)".utf8)
			let ct = try Segment.encryptDerived(
				schedule: schedule, position: pos, associatedData: [0x01, 0x02],
				plaintext: pt)
			let back = try Segment.decryptDerived(
				schedule: schedule, position: pos, associatedData: [0x01, 0x02],
				ciphertext: ct)
			#expect(back == pt)
		}
	}

	@Test func derivedModeAADIsEmptyWithoutAssociatedData() {
		let kdf = SuiteRegistry.kdf(id: 0x0001)!
		#expect(Segment.aadDerivedMode(associatedData: [], kdf: kdf) == [])
		#expect(!Segment.aadDerivedMode(associatedData: [0x09], kdf: kdf).isEmpty)
	}
}
