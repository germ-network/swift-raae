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
	private let siv = try! SEALConfiguration(
		profile: .readWrite, aeadID: 0x001F, kdfID: 0x0001, segmentMax: 16384)

	/// `workloadLimit` is `floor(2^(128 - A) / 102)` for AES-256-GCM-SIV in derived
	/// mode, and `nil` in random mode and for non-MRAE AEADs. Derived MRAE has no
	/// per-epoch-key or per-segment cap besides it.
	@Test func workloadLimitIsTheSpecTerm() throws {
		func budget(_ aeadID: UInt16, _ mode: PayloadInfo.NonceMode, _ protocolID: [UInt8])
			throws -> UsageBudget
		{
			try PayloadSchedule(
				protocolID: protocolID,
				cek: SEALConfiguration.generateCEK(),
				payloadInfo: PayloadInfo(
					aeadID: aeadID, segmentMax: 16384, kdfID: 0x0001,
					snapID: protocolID == ProtocolID.mutable ? 1 : 0,
					nonceMode: mode,
					epochLength: 16, salt: [UInt8](repeating: 1, count: 32))
			).usageBudget(advantageLog2: 40)
		}
		let derived = try budget(0x001F, .derived, ProtocolID.mutable)
		#expect(derived.workloadLimit == (UInt128(1) << 88) / 102)
		#expect(derived.perEpochKeyLog2 == 64)
		#expect(try budget(0x0002, .random, ProtocolID.mutable).workloadLimit == nil)
		#expect(try budget(0x0002, .derived, ProtocolID.immutable).workloadLimit == nil)
	}

	/// `accountedBlocks` is `ceil(|M|/16) + ceil(|segment_aad|/16) + 1`, including at
	/// zero lengths and block boundaries; through the engine, a non-empty `A_i` is
	/// counted at its encoded length (`|A_i| + 13`).
	@Test func accountedBlocksCountsPlaintextAADAndLength() throws {
		#expect(
			UsageBudget.accountedBlocks(plaintextByteCount: 0, segmentAADByteCount: 0)
				== 1)
		#expect(
			UsageBudget.accountedBlocks(plaintextByteCount: 16, segmentAADByteCount: 0)
				== 2)
		#expect(
			UsageBudget.accountedBlocks(plaintextByteCount: 17, segmentAADByteCount: 16)
				== 4)

		func pairBlocks(plaintext: Int, associatedData: Int) throws -> UInt64? {
			let writer = try siv.startEncryption(cek: SEALConfiguration.generateCEK())
			_ = try writer.encrypt(
				[UInt8](repeating: 1, count: plaintext),
				at: SegmentPosition(index: 0, isFinal: true),
				associatedData: [UInt8](repeating: 2, count: associatedData))
			return try writer.finalize().usageState.pairBlocks[0]
		}
		// No A_i: the segment AAD is empty. 5-octet A_i: 18 encoded octets, 2 blocks.
		#expect(try pairBlocks(plaintext: 20, associatedData: 0) == 3)
		#expect(try pairBlocks(plaintext: 20, associatedData: 5) == 5)
		// 3-octet A_i: 16 encoded octets, exactly 1 block; 4 octets spills into a second.
		#expect(try pairBlocks(plaintext: 16, associatedData: 3) == 3)
		#expect(try pairBlocks(plaintext: 16, associatedData: 4) == 4)
	}

	/// The writer and the rewriter refuse the encryption that would take
	/// `L_obj * B_obj` past the limit, with `workloadBudgetExceeded`, and leave their
	/// state unchanged.
	@Test func encryptionPastTheLimitIsRefused() throws {
		// One-octet segments account 2 blocks. At A = 119 the limit is floor(2^9/102) = 5:
		// one segment gives 2 * 2 = 4, two give 4 * 2 = 8.
		let cek = SEALConfiguration.generateCEK()
		let writer = try SEALConfiguration.startEncryptionForTesting(
			configuration: siv, cek: cek, advantageLog2: 119)
		_ = try writer.encrypt([1], at: SegmentPosition(index: 0, isFinal: false))
		for _ in 0..<2 {
			// Refused, and not recorded: the index stays free rather than "written".
			#expect(throws: SEALError.workloadBudgetExceeded) {
				_ = try writer.encrypt(
					[1], at: SegmentPosition(index: 1, isFinal: true))
			}
		}
		#expect(throws: SEALError.malformedFinality(finalIndex: nil, maxIndex: 0)) {
			_ = try writer.finalize()
		}

		// The rewriter. At A = 117 the limit is floor(2^11/102) = 20: the object's first
		// write gives 2 * 2, the first rewrite 4 * 4 = 16, the second 6 * 6 = 36.
		let author = try SEALConfiguration.startEncryptionForTesting(
			configuration: siv, cek: cek, advantageLog2: 117)
		let segment = try author.encrypt([1], at: SegmentPosition(index: 0, isFinal: true))
		let object = try author.finalize()
		#expect(object.usageState.pairBlocks == [0: 2])
		let rewriter = try SEALConfiguration.resumeWritingForTesting(
			configuration: siv, cek: cek, header: object.header,
			snapshot: object.snapshot!.keyedSnapshot, segments: [segment],
			usageState: object.usageState, advantageLog2: 117)
		let (replacement, _) = try rewriter.rewrite([2], replacing: segment)
		#expect(rewriter.usageState.pairBlocks == [0: 4])
		let before = rewriter.usageState
		#expect(throws: SEALError.workloadBudgetExceeded) {
			_ = try rewriter.rewrite([3], replacing: replacement)
		}
		#expect(rewriter.usageState == before)

		// Counter overflow counts as exceeded.
		let saturated = try SEALConfiguration.resumeWritingForTesting(
			configuration: siv, cek: cek, header: object.header,
			snapshot: object.snapshot!.keyedSnapshot, segments: [segment],
			usageState: SEALUsageState(pairBlocks: [0: UInt64.max - 1]),
			advantageLog2: 1)
		#expect(throws: SEALError.workloadBudgetExceeded) {
			_ = try saturated.rewrite([2], replacing: segment)
		}
	}

	/// The per-pair totals survive finalize → resumeWriting through
	/// ``SEALUsageState/pairBlocks``, so a resumed rewriter stops where an
	/// uninterrupted one would.
	@Test func workloadSurvivesResume() throws {
		let cek = SEALConfiguration.generateCEK()
		let author = try SEALConfiguration.startEncryptionForTesting(
			configuration: siv, cek: cek, advantageLog2: 117)
		let segment = try author.encrypt([1], at: SegmentPosition(index: 0, isFinal: true))
		let object = try author.finalize()
		func resume(
			_ segment: SealedSegment, _ snapshot: SEALSnapshot, _ state: SEALUsageState
		) throws -> SEALRewriter {
			try SEALConfiguration.resumeWritingForTesting(
				configuration: siv, cek: cek, header: object.header,
				snapshot: snapshot.keyedSnapshot, segments: [segment],
				usageState: state,
				advantageLog2: 117)
		}
		let first = try resume(segment, object.snapshot!, object.usageState)
		let (replacement, snapshot) = try first.rewrite([2], replacing: segment)
		// Uninterrupted: the next rewrite is the one past the limit.
		#expect(throws: SEALError.workloadBudgetExceeded) {
			_ = try first.rewrite([3], replacing: replacement)
		}
		// Frozen and resumed with the persisted state: the same refusal.
		let resumed = try resume(replacement, snapshot, first.usageState)
		#expect(resumed.usageState.pairBlocks == [0: 4])
		#expect(throws: SEALError.workloadBudgetExceeded) {
			_ = try resumed.rewrite([3], replacing: replacement)
		}
	}

	/// `B_obj` is the largest pair total over the object, so a heavy segment makes later
	/// light writes dearer, and the limit itself is admitted.
	@Test func workloadUsesThePeakPairAndAdmitsTheLimit() throws {
		let cek = SEALConfiguration.generateCEK()
		// A = 116: limit floor(2^12/102) = 40. A 49-octet segment accounts 5 blocks.
		let writer = try SEALConfiguration.startEncryptionForTesting(
			configuration: siv, cek: cek, advantageLog2: 116)
		let heavy = try writer.encrypt(
			[UInt8](repeating: 1, count: 49),
			at: SegmentPosition(index: 0, isFinal: false))
		// L = 7, B = 5: 35 <= 40. A third segment would give 9 * 5 = 45.
		let light = try writer.encrypt([1], at: SegmentPosition(index: 1, isFinal: true))
		let peakWriter = try SEALConfiguration.startEncryptionForTesting(
			configuration: siv, cek: cek, advantageLog2: 116)
		_ = try peakWriter.encrypt(
			[UInt8](repeating: 1, count: 49),
			at: SegmentPosition(index: 0, isFinal: false))
		_ = try peakWriter.encrypt([1], at: SegmentPosition(index: 1, isFinal: false))
		#expect(throws: SEALError.workloadBudgetExceeded) {
			_ = try peakWriter.encrypt(
				[1], at: SegmentPosition(index: 2, isFinal: true))
		}
		// A resumed rewriter keeps the peak: rewriting the light segment gives L = 9,
		// B = max(5, 4) = 5, so 45 > 40.
		let object = try writer.finalize()
		let rewriter = try SEALConfiguration.resumeWritingForTesting(
			configuration: siv, cek: cek, header: object.header,
			snapshot: object.snapshot!.keyedSnapshot, segments: [heavy, light],
			usageState: object.usageState, advantageLog2: 116)
		#expect(throws: SEALError.workloadBudgetExceeded) {
			_ = try rewriter.rewrite([2], replacing: light)
		}

		// A = 119: limit 5. Empty segments account one block each, so L = n and B = 1:
		// five are admitted, the sixth is refused.
		let exact = try SEALConfiguration.startEncryptionForTesting(
			configuration: siv, cek: cek, advantageLog2: 119)
		for index in 0..<5 {
			_ = try exact.encrypt(
				[], at: SegmentPosition(index: UInt64(index), isFinal: false))
		}
		#expect(throws: SEALError.workloadBudgetExceeded) {
			_ = try exact.encrypt([], at: SegmentPosition(index: 5, isFinal: true))
		}
	}

	/// A refused call counts nothing: the writer checks its own discipline before it
	/// encrypts, so a duplicate index or a call after `finalize` costs no budget.
	@Test func refusedWritesAreNotCounted() throws {
		let cek = SEALConfiguration.generateCEK()
		let writer = try SEALConfiguration.startEncryptionForTesting(
			configuration: siv, cek: cek, advantageLog2: 100)
		_ = try writer.encrypt([1], at: SegmentPosition(index: 0, isFinal: true))
		#expect(throws: SEALError.duplicateSegmentIndex(0)) {
			_ = try writer.encrypt([1], at: SegmentPosition(index: 0, isFinal: false))
		}
		#expect(throws: SEALError.duplicateFinalSegment(existing: 0, new: 1)) {
			_ = try writer.encrypt([1], at: SegmentPosition(index: 1, isFinal: true))
		}
		let usage = try writer.finalize().usageState
		#expect(usage.pairBlocks == [0: 2])
		#expect(usage.epochCounts.values.reduce(0, +) == 1)
		#expect(throws: SEALError.alreadyFinalized) {
			_ = try writer.encrypt([1], at: SegmentPosition(index: 2, isFinal: false))
		}
	}

	/// Persisted counters whose sum passes `UInt64` count as exceeded, and a rewrite
	/// counts its encoded segment AAD and commits nothing when the encryption fails.
	@Test func rewriteSaturatesCountsAADAndCommitsOnSuccess() throws {
		let cek = SEALConfiguration.generateCEK()
		let author = try SEALConfiguration.startEncryptionForTesting(
			configuration: siv, cek: cek, advantageLog2: 100)
		let segment = try author.encrypt([1], at: SegmentPosition(index: 0, isFinal: true))
		let object = try author.finalize()
		func resume(_ state: SEALUsageState, _ advantage: Int) throws -> SEALRewriter {
			try SEALConfiguration.resumeWritingForTesting(
				configuration: siv, cek: cek, header: object.header,
				snapshot: object.snapshot!.keyedSnapshot, segments: [segment],
				usageState: state, advantageLog2: advantage)
		}

		// Two entries of 2^63 sum to 2^64: the next encryption is refused, not wrapped.
		let saturated = try resume(
			SEALUsageState(pairBlocks: [0: 1 << 63, 5: 1 << 63]), 1)
		#expect(throws: SEALError.workloadBudgetExceeded) {
			_ = try saturated.rewrite([2], replacing: segment)
		}

		// A 4-octet A_i encodes to 17 octets: 2 blocks, so 1 + 2 + 1 = 4 more at index 0.
		let rewriter = try resume(object.usageState, 100)
		let (replacement, _) = try rewriter.rewrite(
			[2], replacing: segment, associatedData: [1, 2, 3, 4])
		#expect(rewriter.usageState.pairBlocks == [0: 6])

		// An encryption that fails after the check leaves the counters alone.
		let before = rewriter.usageState
		#expect(throws: Segment.SegmentError.self) {
			_ = try rewriter.rewrite(
				[UInt8](repeating: 0, count: 16385), replacing: replacement)
		}
		#expect(rewriter.usageState == before)
	}
}
