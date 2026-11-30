import Crypto
import RAAE
import SecretBytes

extension SEALConfiguration {
	/// raAE `StartEnc(K, N, G)` (§3.2): begin authoring one object.
	///
	/// The 32-octet per-object salt is generated internally from the system CSPRNG —
	/// salt uniqueness is what keeps two objects under one CEK from sharing a key
	/// schedule — and the returned writer owns every other sharp edge: nonce
	/// generation, the usage budgets (hard caps), snapshot maintenance, and the
	/// write-each-index-once discipline.
	///
	/// - Parameter globalAssociatedData: the raAE `G` (§4.6) — whole-message
	///   application context, bound into the commitment, never stored; the decryptor
	///   re-supplies it.
	public func startEncryption(
		cek: SymmetricKey, globalAssociatedData: [UInt8] = []
	) throws -> SEALWriter {
		try SEALWriter(
			configuration: self, cek: cek, globalAssociatedData: globalAssociatedData,
			advantageLog2: 32)
	}

	/// Test seam: a writer with a non-default advantage target
	/// (larger values shrink the budgets so tests can reach them). The public path
	/// always uses the draft's `2^-32`.
	static func startEncryptionForTesting(
		configuration: SEALConfiguration, cek: SymmetricKey, advantageLog2: Int
	) throws -> SEALWriter {
		try SEALWriter(
			configuration: configuration, cek: cek, globalAssociatedData: [],
			advantageLog2: advantageLog2)
	}
}

/// The authoring half of the engine: `EncSeg` over an immutable schedule with the
/// discipline the spec assigns to writers built in — each index written exactly once
/// (in-place rewrite of a `SEAL-RW-v1` object belongs to ``SEALRewriter``, which also rebinds the snapshot), one final
/// segment which must be the highest index, hard usage-budget caps, and
/// internal snapshot accounting (the raw accumulator never leaves the writer).
///
/// A mutable reference type and **not** `Sendable`; serialize external access.
/// Accounting is per-instance and in-memory, and holds one entry per written index
/// (`O(n_seg)`).
///
/// - Important: there is **no mid-authoring resume**. The salt is writer-internal,
///   so an interrupted authoring session cannot be continued — a fresh writer
///   derives a fresh schedule and the interrupted pass's segments are unusable
///   (crypto-safe; the work is lost). Author in one session. Rewriting a *finalized*
///   `SEAL-RW-v1` object across processes is
///   ``SEALConfiguration/resumeWriting(cek:header:snapshot:segments:usageState:globalAssociatedData:)``.
public final class SEALWriter {
	public let configuration: SEALConfiguration
	/// Available immediately: salt and commitment are fixed at `StartEnc`.
	public let header: SealedObjectHeader

	private let schedule: PayloadSchedule
	private let budget: UsageBudget
	private let snapshotHash: MaskedMultisetHash?
	/// The raw accumulator, never published — `nil` exactly when there is no
	/// snapshot authenticator (`SEAL-RO-v1`, `snap_id 0x0000`).
	private var accumulator: SecretBytes?
	private var epochCounts: [UInt64: UInt64] = [:]
	/// Present exactly for derived-nonce MRAE objects.
	private var meter: WorkloadMeter?
	private var written: Set<UInt64> = []
	private var maxIndex: UInt64?
	private var finalIndex: UInt64?
	private var finalized = false

	/// `salt: nil` generates the per-object salt from the system CSPRNG. A caller-pinned
	/// salt exists only for byte-exact vector tests and stays package-internal — a host
	/// choosing salts would reintroduce the uniqueness obligation the engine removes.
	init(
		configuration: SEALConfiguration, cek: SymmetricKey, globalAssociatedData: [UInt8],
		advantageLog2: Int, salt: [UInt8]? = nil
	) throws {
		let info = configuration.payloadInfo(salt: salt ?? randomBytes(32))
		let schedule = try PayloadSchedule(
			protocolID: configuration.profile.protocolID, cek: cek,
			payloadInfo: info, globalAssociatedData: globalAssociatedData)
		self.configuration = configuration
		self.schedule = schedule
		self.header = SealedObjectHeader(
			payloadInfo: info, commitment: schedule.commitment)
		self.budget = schedule.usageBudget(advantageLog2: advantageLog2)
		self.meter = budget.workloadLimit.map { WorkloadMeter(limit: $0) }
		if configuration.snapID == SnapID.maskedMultisetHash {
			let hash = MaskedMultisetHash(schedule: schedule)
			self.snapshotHash = hash
			// `SecretBytes` cannot hold zero bytes; the accumulator is never empty.
			self.accumulator = try SecretBytes(
				bytes: [UInt8](repeating: 0, count: hash.outputSize))
		} else {
			self.snapshotHash = nil
			self.accumulator = nil
		}
	}

	/// raAE `EncSeg` (§3.2) with the engine's discipline. Returns the segment for
	/// the host to place; in random nonce mode the freshly generated nonce rides in
	/// ``SealedSegment/nonce`` and must be stored, in derived mode it is `nil`.
	public func encrypt(
		_ plaintext: [UInt8], at position: SegmentPosition,
		associatedData: [UInt8] = []
	) throws -> SealedSegment {
		guard !finalized else { throw SEALError.alreadyFinalized }
		guard !written.contains(position.index) else {
			throw SEALError.duplicateSegmentIndex(position.index)
		}
		if position.isFinal, let existing = finalIndex {
			throw SEALError.duplicateFinalSegment(
				existing: existing, new: position.index)
		}
		// Hard per-epoch-key cap. Each index is written exactly once, which is the
		// per-segment discipline.
		let epoch = position.index >> schedule.payloadInfo.epochLength
		let nextCount = (epochCounts[epoch] ?? 0) + 1
		if exceedsBudget(nextCount, limitLog2: budget.perEpochKeyLog2) {
			throw SEALError.epochBudgetExceeded(
				epochIndex: epoch, limitLog2: budget.perEpochKeyLog2)
		}
		// Derived-nonce MRAE: the object workload, checked before anything is encrypted.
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
		switch configuration.nonceMode {
		case .random:
			let (nonce, ct) = try Segment.encryptRandom(
				schedule: schedule, position: position,
				associatedData: associatedData, plaintext: plaintext,
				nonce: Segment.freshNonce(for: schedule.aead))
			segment = SealedSegment(position: position, nonce: nonce, ciphertext: ct)
		case .derived:
			// The unmetered core seam: this writer *is* the meter (the
			// write-each-index-once set above), which is what licenses the
			// write-once non-MRAE pairing (§4.5.3.2).
			let ct = try Segment.encryptDerivedUnmetered(
				schedule: schedule, position: position,
				associatedData: associatedData, plaintext: plaintext)
			segment = SealedSegment(position: position, nonce: nil, ciphertext: ct)
		}

		// Commit state only after the encryption succeeded.
		epochCounts[epoch] = nextCount
		if let pairTotal {
			meter?.commit(adding: blocks, at: position.index, pairTotal: pairTotal)
		}
		written.insert(position.index)
		maxIndex = max(maxIndex ?? position.index, position.index)
		if position.isFinal { finalIndex = position.index }
		if let hash = snapshotHash, let current = accumulator {
			accumulator = xorIntoSecret(
				current,
				hash.contribution(
					index: position.index,
					tag: segment.tag(length: schedule.aead.tagLength)))
		}
		return segment
	}

	/// Complete the object: enforce the finality shape (a non-empty object's unique
	/// final segment is its highest index, and its indices are exactly `0..n_seg-1`) and,
	/// under `SEAL-RW-v1`, publish the snapshot over the recorded set. The writer is
	/// single-use; further calls throw.
	///
	/// - Throws: ``SEALError/malformedFinality(finalIndex:maxIndex:)`` when the highest
	///   index is not final; ``SEALError/incompleteSegmentSet`` for a gap below it;
	///   ``SEALError/emptyImmutableObject`` for no segments under `SEAL-RO-v1`.
	public func finalize() throws -> SealedObject {
		guard !finalized else { throw SEALError.alreadyFinalized }
		if let maxIndex {
			guard finalIndex == maxIndex else {
				throw SEALError.malformedFinality(
					finalIndex: finalIndex, maxIndex: maxIndex)
			}
			guard UInt64(written.count) - 1 == maxIndex else {
				throw SEALError.incompleteSegmentSet
			}
		} else if snapshotHash == nil {
			throw SEALError.emptyImmutableObject
		}
		finalized = true
		let snapshot: SEALSnapshot?
		if let hash = snapshotHash, let current = accumulator {
			let state = hash.publishedState(
				segmentCount: UInt64(written.count),
				accumulator: current.withUnsafeBytes { Array($0) })
			snapshot = SEALSnapshot(
				keyedSnapshot: state.keyedSnapshot,
				wrappedAccumulator: state.wrappedAccumulator)
		} else {
			snapshot = nil
		}
		return SealedObject(
			header: header, snapshot: snapshot, segmentCount: UInt64(written.count),
			usageState: SEALUsageState(
				epochCounts: epochCounts, pairBlocks: meter?.pairBlocks ?? [:]))
	}
}

/// `count > 2^limitLog2`, guarding the shift edges (≥ 64 ⇒ unbounded).
func exceedsBudget(_ count: UInt64, limitLog2: Int) -> Bool {
	if limitLog2 >= 64 { return false }
	if limitLog2 < 0 { return true }
	return count > (UInt64(1) << UInt64(limitLog2))
}

func xor(_ lhs: [UInt8], _ rhs: [UInt8]) -> [UInt8] {
	precondition(lhs.count == rhs.count)
	var out = lhs
	for i in out.indices { out[i] ^= rhs[i] }
	return out
}
