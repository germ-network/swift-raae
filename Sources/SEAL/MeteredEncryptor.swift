import RAAE

/// The encryption step shared by ``SEALWriter`` and ``SEALRewriter``: the per-epoch-key
/// cap, the derived-nonce MRAE object workload, the nonce-mode switch and the commit of
/// both counters only once the encryption has succeeded. What each caller adds on top
/// (write-each-index-once and finality, or the verified tag set) stays with the caller.
struct MeteredEncryptor {
	let schedule: PayloadSchedule
	private let nonceMode: PayloadInfo.NonceMode
	private let budget: UsageBudget
	private var epochCounts: [UInt64: UInt64]
	/// Present exactly for derived-nonce MRAE objects.
	private var meter: WorkloadMeter?

	/// - Parameter usageState: counters carried over from an earlier session; empty for
	///   a new object.
	init(
		schedule: PayloadSchedule, nonceMode: PayloadInfo.NonceMode, advantageLog2: Int,
		usageState: SEALUsageState = SEALUsageState()
	) {
		self.schedule = schedule
		self.nonceMode = nonceMode
		self.budget = schedule.usageBudget(advantageLog2: advantageLog2)
		self.epochCounts = usageState.epochCounts
		self.meter = budget.workloadLimit.map {
			WorkloadMeter(limit: $0, pairBlocks: usageState.pairBlocks)
		}
	}

	/// The counters including every encryption so far.
	var usageState: SEALUsageState {
		SEALUsageState(epochCounts: epochCounts, pairBlocks: meter?.pairBlocks ?? [:])
	}

	/// Encrypt one segment. Nothing is counted unless the encryption succeeds.
	///
	/// - Throws: ``SEALError/epochBudgetExceeded(epochIndex:limitLog2:)`` and
	///   ``SEALError/workloadBudgetExceeded``, both before anything is encrypted.
	mutating func encrypt(
		_ plaintext: [UInt8], at position: SegmentPosition, associatedData: [UInt8]
	) throws -> SealedSegment {
		let epoch = position.index >> schedule.payloadInfo.epochLength
		let nextCount = (epochCounts[epoch] ?? 0) + 1
		if exceedsBudget(nextCount, limitLog2: budget.perEpochKeyLog2) {
			throw SEALError.epochBudgetExceeded(
				epochIndex: epoch, limitLog2: budget.perEpochKeyLog2)
		}
		let blocks =
			meter == nil
			? 0
			: UsageBudget.accountedBlocks(
				plaintextByteCount: plaintext.count,
				segmentAADByteCount: Segment.aadDerivedMode(
					associatedData: associatedData, kdf: schedule.kdf
				).count)
		let pairTotal = try meter?.check(adding: blocks, at: position.index)

		let segment: SealedSegment
		switch nonceMode {
		case .random:
			let (nonce, ct) = try Segment.encryptRandom(
				schedule: schedule, position: position,
				associatedData: associatedData, plaintext: plaintext,
				nonce: Segment.freshNonce(for: schedule.aead))
			segment = SealedSegment(position: position, nonce: nonce, ciphertext: ct)
		case .derived:
			// The unmetered core seam: the writer's write-each-index-once discipline is
			// what licenses the write-once non-MRAE pairing (raae-04 §4.5.3.2); a rewrite
			// only reaches here with an MRAE AEAD, counted against the workload.
			let ct = try Segment.encryptDerivedUnmetered(
				schedule: schedule, position: position,
				associatedData: associatedData, plaintext: plaintext)
			segment = SealedSegment(position: position, nonce: nil, ciphertext: ct)
		}

		epochCounts[epoch] = nextCount
		if let pairTotal {
			meter?.commit(adding: blocks, at: position.index, pairTotal: pairTotal)
		}
		return segment
	}
}
