import RAAE
import SEAL
import Testing

@Suite("SEAL profiles and engine caps")
struct SEALProfileTests {
	@Test func protocolIDsMatchSpec() {
		// seal-concrete-01 Table 5 wire identifiers, pinned both against the core constants and the
		// literal ASCII bytes so neither side can drift silently.
		#expect(SEALProfile.readOnly.protocolID == ProtocolID.immutable)
		#expect(SEALProfile.readWrite.protocolID == ProtocolID.mutable)
		#expect(SEALProfile.readOnly.protocolID == Array("SEAL-RO-v1".utf8))
		#expect(SEALProfile.readWrite.protocolID == Array("SEAL-RW-v1".utf8))
	}

}
