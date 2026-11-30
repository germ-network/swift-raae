import Crypto
import RAAE
import Testing

/// Usage budgets (raae-04 §5.8) — the informational bounds the SEAL writer meters (writer
/// behavior is covered in `SEALTests`).
@Suite("Usage limits")
struct UsageLimitsTests {
	func schedule(aeadID: UInt16, nonceMode: PayloadInfo.NonceMode, segmentMax: UInt32 = 65536)
		throws -> PayloadSchedule
	{
		let info = PayloadInfo(
			aeadID: aeadID, segmentMax: segmentMax, kdfID: 0x0001, snapID: 0x0001,
			nonceMode: nonceMode, epochLength: 1,
			salt: [UInt8](repeating: 0x04, count: 32))
		return try PayloadSchedule(
			protocolID: ProtocolID.mutable,
			cek: SymmetricKey(data: [UInt8](repeating: 0xAA, count: 32)),
			payloadInfo: info)
	}

	// MARK: budget numbers

	@Test func randomModeBudgets() throws {
		// 96-bit nonce, 2^-32 target ⇒ ~2^32 per epoch key; no per-segment cap.
		for id in [UInt16(0x0001), 0x0002, 0x001D] {
			let b = try schedule(aeadID: id, nonceMode: .random).usageBudget()
			#expect(b.perEpochKeyLog2 == 32)
			#expect(b.workloadLimit == nil)
		}
		// AES-128-GCM has the 128-bit-key epoch-key-collision floor; 256-bit suites don't.
		#expect(
			try schedule(aeadID: 0x0001, nonceMode: .random).usageBudget()
				.maxEpochKeysLog2 == 48)
		#expect(
			try schedule(aeadID: 0x0002, nonceMode: .random).usageBudget()
				.maxEpochKeysLog2 == nil)
		#expect(
			try schedule(aeadID: 0x001D, nonceMode: .random).usageBudget()
				.maxEpochKeysLog2 == nil)
	}

	@Test func derivedModeBudgets() throws {
		// AES-256-GCM-SIV: no per-key figure (the object workload replaces it); at
		// 2^-32 the limit is 2^96 / C with C = 102.
		for segmentMax in [UInt32(65536), 16384] {
			let b = try schedule(
				aeadID: 0x001F, nonceMode: .derived, segmentMax: segmentMax
			)
			.usageBudget()
			#expect(b.perEpochKeyLog2 == 64)
			#expect(b.workloadLimit == (UInt128(1) << 96) / 102)
			#expect(b.maxEpochKeysLog2 == nil)
		}
	}

	@Test func workloadLimitClampsTheAdvantageTarget() throws {
		let siv = try schedule(aeadID: 0x001F, nonceMode: .derived)
		#expect(
			siv.usageBudget(advantageLog2: 1).workloadLimit == (UInt128(1) << 127) / 102
		)
		#expect(
			siv.usageBudget(advantageLog2: 0).workloadLimit == (UInt128(1) << 127) / 102
		)
		#expect(
			siv.usageBudget(advantageLog2: -9).workloadLimit == (UInt128(1) << 127)
				/ 102)
		#expect(siv.usageBudget(advantageLog2: 128).workloadLimit == 0)
		#expect(siv.usageBudget(advantageLog2: 4000).workloadLimit == 0)
		#expect(
			try schedule(aeadID: 0x0002, nonceMode: .random).usageBudget().workloadLimit
				== nil)
	}

	@Test func accountedBlocksRoundsEachTermUp() {
		func blocks(_ message: Int, _ aad: Int) -> UInt64 {
			UsageBudget.accountedBlocks(
				plaintextByteCount: message, segmentAADByteCount: aad)
		}
		#expect(blocks(0, 0) == 1)
		#expect(blocks(1, 0) == 2)
		#expect(blocks(16, 0) == 2)
		#expect(blocks(17, 0) == 3)
		#expect(blocks(0, 1) == 2)
		#expect(blocks(16, 16) == 3)
		#expect(blocks(17, 33) == 6)
	}

	@Test func writeOnceDerivedBudgets() throws {
		// Non-MRAE derived is only constructible under SEAL-RO-v1; the budget is the
		// 2^r segment indices an epoch key covers.
		let info = PayloadInfo(
			aeadID: 0x0002, segmentMax: 16384, kdfID: 0x0001, snapID: SnapID.none,
			nonceMode: .derived, epochLength: 3,
			salt: [UInt8](repeating: 0x04, count: 32))
		let sched = try PayloadSchedule(
			protocolID: ProtocolID.immutable,
			cek: SymmetricKey(data: [UInt8](repeating: 0xAA, count: 32)),
			payloadInfo: info)
		let b = sched.usageBudget()
		#expect(b.perEpochKeyLog2 == 3)
		#expect(b.workloadLimit == nil)
		#expect(b.maxEpochKeysLog2 == nil)
	}
}
