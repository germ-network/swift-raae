import RAAE

/// The derived-nonce MRAE object workload of raae-04 §5.8.7.4: `L_obj`, the accounted
/// blocks of every segment encryption under the object, and `B_obj`, the largest total
/// at any one (epoch key, nonce) pair. Each segment index is one such pair, because the
/// engine has no extend or truncate and finality never changes.
///
/// An encryption is refused before it happens if it would take `L_obj * B_obj` past the
/// limit, or if any counter would overflow.
struct WorkloadMeter {
	let limit: UInt128
	private(set) var pairBlocks: [UInt64: UInt64]
	private var totalBlocks: UInt64
	private var peakPairBlocks: UInt64

	/// Counters beyond `UInt64` saturate, so the next encryption is refused.
	init(limit: UInt128, pairBlocks: [UInt64: UInt64] = [:]) {
		self.limit = limit
		self.pairBlocks = pairBlocks
		var total: UInt64 = 0
		for blocks in pairBlocks.values {
			let (sum, overflow) = total.addingReportingOverflow(blocks)
			total = overflow ? .max : sum
		}
		self.totalBlocks = total
		self.peakPairBlocks = pairBlocks.values.max() ?? 0
	}

	/// The pair total at `index` once `blocks` more are encrypted there.
	/// - Throws: ``SEALError/workloadBudgetExceeded``.
	func check(adding blocks: UInt64, at index: UInt64) throws -> UInt64 {
		let (total, totalOverflow) = totalBlocks.addingReportingOverflow(blocks)
		guard !totalOverflow else { throw SEALError.workloadBudgetExceeded }
		// A pair total never exceeds the object total, so this cannot overflow.
		let pair = (pairBlocks[index] ?? 0) + blocks
		let product = UInt128(total) * UInt128(max(peakPairBlocks, pair))
		guard product <= limit else { throw SEALError.workloadBudgetExceeded }
		return pair
	}

	/// Record an encryption that ``check(adding:at:)`` admitted.
	mutating func commit(adding blocks: UInt64, at index: UInt64, pairTotal: UInt64) {
		totalBlocks += blocks
		pairBlocks[index] = pairTotal
		peakPairBlocks = max(peakPairBlocks, pairTotal)
	}
}
