import Crypto
import TestSupport
import Testing

@testable import RAAE

@Suite("AEAD (raae-04 §4.8, seal-concrete-01 Table 1)")
struct AEADTests {
	static let suites: [(String, any AEAD)] = [
		("AES-128-GCM", SuiteRegistry.aead(id: 0x0001)!),
		("AES-256-GCM", SuiteRegistry.aead(id: 0x0002)!),
		("ChaCha20-Poly1305", SuiteRegistry.aead(id: 0x001D)!),
		("AES-256-GCM-SIV", SuiteRegistry.aead(id: 0x001F)!),
	]

	/// No Appendix D vector uses AES-128-GCM, so pin its key handling with the GCM
	/// specification's Test Case 1 (McGrew & Viega, "The Galois/Counter Mode of
	/// Operation", Appendix B): all-zero 128-bit key and 96-bit IV, empty plaintext and
	/// AAD. The output is the bare tag, which depends on the key through `H = E_K(0)`.
	@Test func aes128GCMMatchesPublishedTestCase() throws {
		let aead = try #require(SuiteRegistry.aead(id: 0x0001))
		let key = SymmetricKey(data: [UInt8](repeating: 0, count: 16))
		let nonce = [UInt8](repeating: 0, count: 12)
		let tag = try aead.seal(key: key, nonce: nonce, aad: [], plaintext: [])
		#expect(tag == Hex.decode("58e2fccefa7e3061367f1d57a4e7455a"))
	}

	@Test(arguments: [0x0001, 0x0002, 0x001D, 0x001F] as [UInt16])
	func registryReturnsSuiteWithItsOwnID(_ id: UInt16) throws {
		let aead = try #require(SuiteRegistry.aead(id: id))
		#expect(aead.id == id)
		#expect(aead.keyLength == (id == 0x0001 ? 16 : 32))
		#expect(aead.nonceLength == 12)
		#expect(aead.tagLength == 16)
	}

	/// A ciphertext of exactly `Nt` octets is a bare tag over empty plaintext and opens.
	@Test(arguments: suites)
	func tagOnlyCiphertextOpensToEmpty(_ named: (String, any AEAD)) throws {
		let aead = named.1
		let key = SymmetricKey(data: [UInt8](repeating: 0x07, count: aead.keyLength))
		let nonce = [UInt8](repeating: 0x09, count: aead.nonceLength)
		let tag = try aead.seal(key: key, nonce: nonce, aad: [], plaintext: [])
		#expect(tag.count == aead.tagLength)
		#expect(try aead.open(key: key, nonce: nonce, aad: [], ciphertext: tag) == [])
	}

	@Test(arguments: suites)
	func ciphertextShorterThanTagThrows(_ named: (String, any AEAD)) {
		let aead = named.1
		let key = SymmetricKey(data: [UInt8](repeating: 0x07, count: aead.keyLength))
		let nonce = [UInt8](repeating: 0x09, count: aead.nonceLength)
		let short = [UInt8](repeating: 0, count: aead.tagLength - 1)
		#expect(
			throws: AEADError.invalidParameters(
				"ciphertext shorter than tag (\(aead.tagLength) octets)")
		) {
			try aead.open(key: key, nonce: nonce, aad: [], ciphertext: short)
		}
	}

	@Test(arguments: suites)
	func roundTripAndLayout(_ named: (String, any AEAD)) throws {
		let aead = named.1
		let key = SymmetricKey(data: [UInt8](repeating: 0x07, count: aead.keyLength))
		let nonce = [UInt8](repeating: 0x09, count: aead.nonceLength)
		let aad: [UInt8] = [0xA0, 0xB1]
		let plaintext = Array("hello, segment".utf8)

		let ciphertext = try aead.seal(
			key: key, nonce: nonce, aad: aad, plaintext: plaintext)
		// C_i = ct_i || tag_i, tag is the final Nt octets.
		#expect(ciphertext.count == plaintext.count + aead.tagLength)

		let decrypted = try aead.open(
			key: key, nonce: nonce, aad: aad, ciphertext: ciphertext)
		#expect(decrypted == plaintext)
	}

	@Test(arguments: suites)
	func tamperedTagFails(_ named: (String, any AEAD)) throws {
		let aead = named.1
		let key = SymmetricKey(data: [UInt8](repeating: 0x07, count: aead.keyLength))
		let nonce = [UInt8](repeating: 0x09, count: aead.nonceLength)
		var ciphertext = try aead.seal(
			key: key, nonce: nonce, aad: [], plaintext: [1, 2, 3])
		ciphertext[ciphertext.count - 1] ^= 0xFF
		#expect(throws: AEADError.authenticationFailure) {
			try aead.open(key: key, nonce: nonce, aad: [], ciphertext: ciphertext)
		}
	}

	@Test(arguments: suites)
	func wrongAADFails(_ named: (String, any AEAD)) throws {
		let aead = named.1
		let key = SymmetricKey(data: [UInt8](repeating: 0x07, count: aead.keyLength))
		let nonce = [UInt8](repeating: 0x09, count: aead.nonceLength)
		let ciphertext = try aead.seal(
			key: key, nonce: nonce, aad: [0x01], plaintext: [1, 2, 3])
		#expect(throws: AEADError.authenticationFailure) {
			try aead.open(key: key, nonce: nonce, aad: [0x02], ciphertext: ciphertext)
		}
	}

	@Test(arguments: suites)
	func wrongKeySizeThrows(_ named: (String, any AEAD)) {
		let aead = named.1
		let nonce = [UInt8](repeating: 0x09, count: aead.nonceLength)
		let key = SymmetricKey(data: [0x01])
		let expected = AEADError.invalidParameters(
			"key must be \(aead.keyLength) octets, got 1")
		#expect(throws: expected) {
			try aead.seal(key: key, nonce: nonce, aad: [], plaintext: [1])
		}
		#expect(throws: expected) {
			try aead.open(
				key: key, nonce: nonce, aad: [],
				ciphertext: [UInt8](repeating: 0, count: aead.tagLength + 1))
		}
	}

	@Test func randomBytesHasRequestedCountAndFreshDraws() {
		for count in [0, 1, 12, 32] {
			#expect(randomBytes(count: count).count == count)
		}
		#expect(randomBytes(count: 32) != randomBytes(count: 32))
	}
}
