import Crypto
import RAAE
import SecretBytes

extension SEALConfiguration {
	/// Resume a sealed `SEAL-RW-v1` object for in-place rewriting (raAE `RewriteSeg`,
	/// raae-04 §3.3 / §4.9.2).
	///
	/// The constructor performs the full read-path verification before anything can
	/// be rewritten: commitment (§4.6, via the same path as
	/// ``startDecryption(cek:header:globalAssociatedData:)``), then `SnapVerify` +
	/// the finality rule over the presented segments — the rewriter only ever
	/// operates on a set it has proven to be the one the writer last recorded. The
	/// raw accumulator is then recomputed internally from the tags just verified; it
	/// never crosses the API in either direction.
	///
	/// - Parameter segments: the object's complete current segment set (any order).
	/// - Parameter usageState: the usage counters persisted when the object was
	///   last frozen (``SealedObject/usageState`` or ``SEALRewriter/usageState``).
	///   Required: usage tracking is a MUST (raae-04 §5.8.5), and the engine cannot reconstruct
	///   how many encryptions a key has absorbed.
	/// - Throws: ``SEALError/writeOnceProfileForbidsRewrite`` under `SEAL-RO-v1` —
	///   "an encryptor under SEAL-RO-v1 MUST NOT rewrite a segment once it has been
	///   written" (seal-concrete-01 §3.2).
	public func resumeWriting(
		cek: SymmetricKey, header: SealedObjectHeader, snapshot: [UInt8],
		segments: [SealedSegment], usageState: SEALUsageState,
		globalAssociatedData: [UInt8] = []
	) throws -> SEALRewriter {
		try SEALRewriter(
			configuration: self, cek: cek, header: header, snapshot: snapshot,
			segments: segments, usageState: usageState,
			globalAssociatedData: globalAssociatedData, advantageLog2: 32)
	}

	/// Test seam: a rewriter with a non-default advantage target
	/// (larger values shrink the budgets so tests can reach them).
	static func resumeWritingForTesting(
		configuration: SEALConfiguration, cek: SymmetricKey, header: SealedObjectHeader,
		snapshot: [UInt8], segments: [SealedSegment], usageState: SEALUsageState,
		advantageLog2: Int
	) throws -> SEALRewriter {
		try SEALRewriter(
			configuration: configuration, cek: cek, header: header,
			snapshot: snapshot, segments: segments, usageState: usageState,
			globalAssociatedData: [], advantageLog2: advantageLog2)
	}
}

/// In-place segment replacement over a verified `SEAL-RW-v1` object: each
/// ``rewrite(_:replacing:associatedData:)`` is `RewriteSeg` — a fresh encryption at
/// the same position, the O(1) accumulator update (`remove(i, old_tag)` /
/// `add(i, new_tag)`), and the re-derived snapshot, as one operation (§4.9.2).
/// `n_seg` never changes; extend/truncate are future work.
///
/// A mutable reference type and **not** `Sendable`; serialize external access.
/// Memory: the rewriter holds one tag per segment (`O(n_seg)`).
public final class SEALRewriter {
	public let configuration: SEALConfiguration
	public let header: SealedObjectHeader

	private var encryptor: MeteredEncryptor
	private var schedule: PayloadSchedule { encryptor.schedule }
	private let hash: MaskedMultisetHash
	/// Recomputed from the verified tags; never exposed.
	private var accumulator: SecretBytes
	private let segmentCount: UInt64
	/// index → current tag: `rewrite` only replaces a segment it can match here.
	private var currentTags: [UInt64: [UInt8]]

	/// The usage counters including every rewrite so far — persist on freeze and
	/// hand back to the next `resumeWriting`.
	public var usageState: SEALUsageState { encryptor.usageState }

	init(
		configuration: SEALConfiguration, cek: SymmetricKey, header: SealedObjectHeader,
		snapshot: [UInt8], segments: [SealedSegment], usageState: SEALUsageState,
		globalAssociatedData: [UInt8], advantageLog2: Int
	) throws {
		guard configuration.profile == .readWrite else {
			throw SEALError.writeOnceProfileForbidsRewrite
		}
		// Full read-path verification: commitment, then SnapVerify + finality.
		let reader = try configuration.startDecryption(
			cek: cek, header: header, globalAssociatedData: globalAssociatedData)
		try reader.verifySnapshot(snapshot, segments: segments)

		let schedule = reader.schedule
		let hash = MaskedMultisetHash(schedule: schedule)
		let nSeg = UInt64(segments.count)
		// SnapVerify above proved these tags are the set the keyed snapshot covers, so
		// the accumulator over them is the writer's; `wrapped_acc` is never read.
		let tagged = segments.map {
			(index: $0.position.index, tag: $0.tag(length: schedule.aead.tagLength))
		}
		self.accumulator = try SecretBytes(bytes: hash.accumulator(segments: tagged))

		self.configuration = configuration
		self.header = header
		self.encryptor = MeteredEncryptor(
			schedule: schedule, nonceMode: configuration.nonceMode,
			advantageLog2: advantageLog2, usageState: usageState)
		self.hash = hash
		self.segmentCount = nSeg
		self.currentTags = Dictionary(
			uniqueKeysWithValues: segments.map {
				($0.position.index, $0.tag(length: schedule.aead.tagLength))
			})
	}

	/// `RewriteSeg(S, p, A_i, M'_i, C_i, snapshot)` (§3.3): replace one segment in
	/// place and return the replacement plus the re-derived snapshot state. The
	/// position (index **and** finality) is preserved from `old`, which must carry
	/// the segment's current tag (a stale copy from before an earlier rewrite is
	/// rejected). In derived mode the fixed nonce is deliberately reused — the
	/// configuration guarantees an MRAE AEAD there, and a rewrite with identical
	/// plaintext and context is deterministic (it leaks only equality).
	public func rewrite(
		_ plaintext: [UInt8], replacing old: SealedSegment,
		associatedData: [UInt8] = []
	) throws -> (segment: SealedSegment, snapshot: SEALSnapshot) {
		let position = old.position
		let oldTag = old.tag(length: schedule.aead.tagLength)
		guard currentTags[position.index] == oldTag else {
			throw SEALError.segmentNotInVerifiedSet(position.index)
		}
		// A rewrite is an encryption against the epoch key's pool and the workload.
		let replacement = try encryptor.encrypt(
			plaintext, at: position, associatedData: associatedData)

		// Commit only after the encryption succeeded: remove(i, old) / add(i, new),
		// then re-derive the published snapshot; n_seg is unchanged.
		let newTag = replacement.tag(length: schedule.aead.tagLength)
		accumulator = xorIntoSecret(
			accumulator,
			hash.rewriteDelta(index: position.index, oldTag: oldTag, newTag: newTag))
		currentTags[position.index] = newTag
		let published = hash.publishedState(
			segmentCount: segmentCount,
			accumulator: accumulator.withUnsafeBytes { Array($0) })
		return (
			replacement,
			SEALSnapshot(
				keyedSnapshot: published.keyedSnapshot,
				wrappedAccumulator: published.wrappedAccumulator)
		)
	}
}
