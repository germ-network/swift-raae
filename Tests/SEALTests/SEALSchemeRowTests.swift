import RAAE
import Testing

@testable import SEAL

/// Named instantiations take their row's epoch_length whatever the nonce size
/// (draft-sullivan-seal-concrete-01 §7, Table 10).
@Suite("SEAL scheme rows")
struct SEALSchemeRowTests {
	/// Every scheme's configuration has its row's epoch_length: 32 for simple, 16
	/// otherwise.
	@Test(arguments: [UInt16(0x0001), 0x0002, 0x001D, 0x001F])
	func rowEpochLengthStands(aeadID: UInt16) throws {
		for scheme in SEALScheme.allCases {
			guard
				let config = try? SEALConfiguration(
					scheme: scheme, aeadID: aeadID, kdfID: 0x0001)
			else {
				// SEAL-compact needs an MRAE AEAD.
				#expect(scheme == .compact && aeadID != 0x001F)
				continue
			}
			#expect(config.epochLength == (scheme == .simple ? 32 : 16))
		}
	}
}
