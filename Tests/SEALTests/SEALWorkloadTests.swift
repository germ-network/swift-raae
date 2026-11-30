import Crypto
import Foundation
import RAAE
import Testing

@testable import SEAL

/// Derived-nonce MRAE objects (SEAL-compact) are metered by the object-scoped
/// workload of raae-04 §5.8.7.4, `C * L_obj * B_obj`, and frozen before it passes the
/// advantage target.
@Suite("SEAL derived-nonce MRAE workload")
struct SEALWorkloadTests {
	/// `workloadLimit` is `floor(2^(128 - A) / 102)` for AES-256-GCM-SIV in derived
	/// mode, and `nil` in random mode and for non-MRAE AEADs. Derived MRAE has no
	/// per-epoch-key or per-segment cap besides it.
	@Test(.disabled("pending: derived-nonce MRAE workload is metered"))
	func workloadLimitIsTheSpecTerm() throws {
		Issue.record("not yet written")
	}

	/// `accountedBlocks` is `ceil(|M|/16) + ceil(|segment_aad|/16) + 1`, including at
	/// zero lengths and block boundaries; through the engine, a non-empty `A_i` is
	/// counted at its encoded length (`|A_i| + 13`).
	@Test(.disabled("pending: derived-nonce MRAE workload is metered"))
	func accountedBlocksCountsPlaintextAADAndLength() throws {
		Issue.record("not yet written")
	}

	/// The writer and the rewriter refuse the encryption that would take
	/// `L_obj * B_obj` past the limit, with `workloadBudgetExceeded`, and leave their
	/// state unchanged.
	@Test(.disabled("pending: derived-nonce MRAE workload is metered"))
	func encryptionPastTheLimitIsRefused() throws {
		Issue.record("not yet written")
	}

	/// The per-pair totals survive finalize → resumeWriting through
	/// ``SEALUsageState/pairBlocks``, so a resumed rewriter stops where an
	/// uninterrupted one would.
	@Test(.disabled("pending: derived-nonce MRAE workload is metered"))
	func workloadSurvivesResume() throws {
		Issue.record("not yet written")
	}
}
