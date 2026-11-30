import Testing

@testable import RAAE

@Suite("PayloadInfo")
struct PayloadInfoTests {
	@Test func validationRejectsBadParameters() {
		var info = PayloadInfo(
			aeadID: 2, segmentMax: 16384, kdfID: 1, snapID: 1,
			nonceMode: .random, epochLength: 1, salt: [UInt8](repeating: 4, count: 32))
		#expect(throws: Never.self) { try info.validate() }

		info.segmentMax = 4095
		#expect(throws: PayloadInfo.ValidationError.self) { try info.validate() }
		info.segmentMax = 12288  // not a power of two
		#expect(throws: PayloadInfo.ValidationError.self) { try info.validate() }
		info.segmentMax = 16384
		info.epochLength = 64
		#expect(throws: PayloadInfo.ValidationError.self) { try info.validate() }
	}
}
