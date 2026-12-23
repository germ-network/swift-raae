import Foundation
import TestSupport
import Testing

@testable import RAAE

/// The incremental `LH` (raae-04 §4.3).
@Suite("LongHash")
struct LongHashTests {
	static let input = (0..<1000).map { UInt8(truncatingIfNeeded: $0 &* 7) }

	/// Any split of the input gives `KeyDerivation.longHash` of the whole, under every KDF.
	@Test(arguments: [UInt16(0x0001), 0x0002, 0x0003])
	func anySplitEqualsTheOneShotHash(kdfID: UInt16) throws {
		let kdf = try #require(SuiteRegistry.kdf(id: kdfID))
		let whole = kdf.longHash(Self.input)
		#expect(whole.count == kdf.outputSize)
		for size in [1, 63, 64, 65, 128, 999, 1000] {
			var hash = try LongHash(kdfID: kdfID)
			for start in stride(from: 0, to: Self.input.count, by: size) {
				hash.update(data: Self.input[start...].prefix(size))
			}
			#expect(hash.finalize() == whole)
		}
		#expect(try LongHash(kdfID: kdfID).finalize() == kdf.longHash([]))
	}

	/// `LH(ct_0)` as printed in seal-concrete-01 Appendix D.21's `leaf(0)`.
	@Test func matchesThePublishedDigest() throws {
		let vector = try Vectors.load("D21")
		let ciphertext = Hex.decode((vector["ciphertexts_hex"] as! [String])[0])
		let leaf = (vector["leaves_hex"] as! [String])[0]
		var hash = try LongHash(kdfID: 0x0001)
		hash.update(data: Data(ciphertext))
		#expect(Hex.encode(hash.finalize()) == leaf.prefix(64))
	}

	/// Finalizing gives the digest of the prefix and does not disturb later updates.
	@Test(arguments: [UInt16(0x0001), 0x0002, 0x0003])
	func finalizeGivesAPrefixDigestAndLeavesTheHashUsable(kdfID: UInt16) throws {
		let kdf = try #require(SuiteRegistry.kdf(id: kdfID))
		var hash = try LongHash(kdfID: kdfID)
		hash.update(data: Self.input[..<300])
		#expect(hash.finalize() == kdf.longHash(Array(Self.input[..<300])))
		#expect(hash.finalize() == kdf.longHash(Array(Self.input[..<300])))
		hash.update(data: Self.input[300...])
		#expect(hash.finalize() == kdf.longHash(Self.input))
	}

	@Test func unknownKDFIsRejected() {
		#expect(throws: PayloadSchedule.ScheduleError.unsupportedKDF(0x0010)) {
			_ = try LongHash(kdfID: 0x0010)
		}
	}
}
