import Crypto
import Foundation
import RAAE
import Testing

@testable import SEAL

/// A segment set is whole only if its indices are exactly 0..n_seg-1 with the final
/// one last; without a snapshot authenticator it also has at least one segment.
@Suite("SEAL segment-set shape")
struct SEALFinalityTests {
	/// `verifyFinality` rejects `{0, 2 final}` and any other gap.
	@Test(.disabled("pending: segment sets are contiguous and non-empty"))
	func readerRejectsNonContiguousSet() throws {
		Issue.record("not yet written")
	}

	/// Under `SEAL-RO-v1` an empty presented set is rejected.
	@Test(.disabled("pending: segment sets are contiguous and non-empty"))
	func readerRejectsEmptySetWithoutSnapshot() throws {
		Issue.record("not yet written")
	}

	/// `finalize` rejects a written set with a gap below the final index.
	@Test(.disabled("pending: segment sets are contiguous and non-empty"))
	func writerRejectsNonContiguousSet() throws {
		Issue.record("not yet written")
	}

	/// `finalize` with no segments throws `emptyImmutableObject` under `SEAL-RO-v1`.
	@Test(.disabled("pending: segment sets are contiguous and non-empty"))
	func writerRejectsEmptyReadOnlyObject() throws {
		Issue.record("not yet written")
	}

	/// Under `SEAL-RW-v1` the empty object is valid: it finalizes, and its snapshot
	/// verifies over the empty set.
	@Test(.disabled("pending: segment sets are contiguous and non-empty"))
	func emptyReadWriteObjectIsValid() throws {
		Issue.record("not yet written")
	}
}
