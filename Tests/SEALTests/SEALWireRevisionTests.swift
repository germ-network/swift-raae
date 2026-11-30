import Crypto
import Foundation
import RAAE
import Testing

@testable import SEAL

/// The engine writes raae-04 objects and version-2 envelopes, and a configuration
/// carrying the draft-02 revision reproduces the shipped format end to end.
@Suite("SEAL wire revisions")
struct SEALWireRevisionTests {
	/// A draft-02 configuration seals F.23's plaintext to F.23's stored object, and
	/// opens it.
	@Test(.disabled("pending: engine threads the wire revision"))
	func draft02ConfigurationReproducesF23() throws {
		Issue.record("not yet written")
	}

	/// Each revision's object fails the other's commitment check.
	@Test(.disabled("pending: engine threads the wire revision"))
	func revisionsRejectEachOther() throws {
		Issue.record("not yet written")
	}

	/// `withWireRevision(.draft02SealSimple)` throws for every configuration but the
	/// `SEAL-simple` row, under any cipher suite.
	@Test(.disabled("pending: engine threads the wire revision"))
	func draft02RequiresSealSimpleShape() throws {
		Issue.record("not yet written")
	}

	/// Current envelopes carry version 0x02 and draft-02 ones 0x01; ``SEALEnvelope/parse(_:)``
	/// rejects 0x01 as `unsupportedEnvelopeVersion`.
	@Test(.disabled("pending: engine threads the wire revision"))
	func envelopeVersionNamesRevision() throws {
		Issue.record("not yet written")
	}
}
