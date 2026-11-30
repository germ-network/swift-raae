import Crypto
import Foundation

/// Constant-time byte comparison for authenticators (commitment, snapshot).
public enum ConstantTime {
	/// `true` iff the two byte strings are equal, in time independent of where they
	/// differ (length is treated as public).
	public static func equals(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
		guard lhs.count == rhs.count else { return false }
		var diff: UInt8 = 0
		for i in lhs.indices {
			diff |= lhs[i] ^ rhs[i]
		}
		return diff == 0
	}
}

/// Masked multiset hash snapshot authenticator (`snap_id = 0x0001`, draft §4.7.4).
///
/// Publishes `snapshot = (acc XOR mask) || snapshot_tag`, where `acc` is the XOR of the
/// per-segment contributions, the tag is a MAC over `(n_seg, acc)`, and the mask is a
/// deterministic one-time pad derived from the tag. The accumulator is order-independent
/// and updates in O(1) on rewrite.
public struct MaskedMultisetHash {
	public let protocolID: [UInt8]
	public let kdf: KeyDerivation
	/// Snapshot key (`snap_key`). Internal + zeroizing; raae-04 §5.7: "not exposed through the interface".
	let snapKey: SymmetricKey

	/// `Nh` — the accumulator/tag/mask width.
	public var outputSize: Int { kdf.outputSize }

	public init(schedule: PayloadSchedule) {
		self.protocolID = schedule.protocolID
		self.kdf = schedule.kdf
		self.snapKey = schedule.snapKey
	}

	init(protocolID: [UInt8], kdf: KeyDerivation, snapKey: SymmetricKey) {
		self.protocolID = protocolID
		self.kdf = kdf
		self.snapKey = snapKey
	}

	/// `contrib(i) = KDF(protocol_id, "acc_contrib", [snap_key], [uint64(i), tag(i)], Nh)`.
	public func contribution(index: UInt64, tag: [UInt8]) -> [UInt8] {
		kdf.derive(
			protocolID: protocolID, label: Label.accContrib,
			ikm: snapKey, info: [Bytes.uint64(index), tag],
			outputLength: outputSize)
	}

	/// `acc = XOR of contrib(i)` over the supplied segments (order-independent).
	///
	/// The raw accumulator is internal state, kept only so rewrites are O(1) — never
	/// publish it. The published form is
	/// ``snapshotValue(segmentCount:accumulator:)``, which masks it.
	public func accumulator(segments: [(index: UInt64, tag: [UInt8])]) -> [UInt8] {
		var acc = [UInt8](repeating: 0, count: outputSize)
		for segment in segments {
			acc = xor(acc, contribution(index: segment.index, tag: segment.tag))
		}
		return acc
	}

	/// `snapshot_tag = KDF(protocol_id, "snapshot_tag", [snap_key], [uint64(n_seg), acc], Nh)`.
	public func snapshotTag(segmentCount: UInt64, accumulator: [UInt8]) -> [UInt8] {
		kdf.derive(
			protocolID: protocolID, label: Label.snapshotTag,
			ikm: snapKey, info: [Bytes.uint64(segmentCount), accumulator],
			outputLength: outputSize)
	}

	/// `mask = KDF(protocol_id, "snapshot_mask", [snap_key], [uint64(n_seg), snapshot_tag], Nh)`.
	public func mask(segmentCount: UInt64, snapshotTag: [UInt8]) -> [UInt8] {
		kdf.derive(
			protocolID: protocolID, label: Label.snapshotMask,
			ikm: snapKey, info: [Bytes.uint64(segmentCount), snapshotTag],
			outputLength: outputSize)
	}

	/// The published `snapshot = (acc XOR mask) || snapshot_tag`.
	public func snapshotValue(segmentCount: UInt64, accumulator: [UInt8]) -> [UInt8] {
		let tag = snapshotTag(segmentCount: segmentCount, accumulator: accumulator)
		let pad = mask(segmentCount: segmentCount, snapshotTag: tag)
		return xor(accumulator, pad) + tag
	}

	/// The keyed snapshot: `KDF(protocol_id, "snap_acc", [snap_key],
	/// [uint64(n_seg), acc], Nh)`. Takes the raw accumulator, which the spec forbids
	/// surfacing, so it stays inside the package.
	package func keyedSnapshot(segmentCount: UInt64, accumulator: [UInt8]) -> [UInt8] {
		preconditionFailure("unimplemented")
	}

	/// The state a writer publishes for the current set: the keyed snapshot, and
	/// `wrapped_acc = acc XOR acc_mask(n_seg, keyedSnapshot)`, which a layout stores
	/// as this authenticator's aux region.
	package func publishedState(segmentCount: UInt64, accumulator: [UInt8])
		-> (keyedSnapshot: [UInt8], wrappedAccumulator: [UInt8])
	{
		preconditionFailure("unimplemented")
	}

	/// O(1) rewrite update: remove the old contribution and add the new one (§4.7.4).
	/// The segment count is unchanged. Operates on (and returns) the raw accumulator —
	/// see the publication note on ``accumulator(segments:)``.
	public func rewrittenAccumulator(
		accumulator: [UInt8], index: UInt64, oldTag: [UInt8], newTag: [UInt8]
	) -> [UInt8] {
		xor(accumulator, rewriteDelta(index: index, oldTag: oldTag, newTag: newTag))
	}

	/// The XOR a rewrite applies to the accumulator: `contrib(i, old) XOR contrib(i, new)`.
	/// Package-scoped so the SEAL engine can fold it into a `SecretBytes` accumulator
	/// without materializing one.
	package func rewriteDelta(index: UInt64, oldTag: [UInt8], newTag: [UInt8]) -> [UInt8] {
		xor(
			contribution(index: index, tag: oldTag),
			contribution(index: index, tag: newTag))
	}

	/// `SnapVerify`: recompute the snapshot over the present segments and compare it,
	/// constant-time, to the published value. `n_seg` is the number of segments supplied.
	///
	/// - Note: verification proves the presented set matches the snapshot, not that the
	///   snapshot is current — a complete old `(segments, snapshot)` pair replays.
	///   Freshness/rollback protection is the host's obligation: bind the snapshot to a
	///   version, or store it authenticated out of band.
	public func verify(snapshot expected: [UInt8], segments: [(index: UInt64, tag: [UInt8])])
		-> Bool
	{
		let acc = accumulator(segments: segments)
		let recomputed = snapshotValue(
			segmentCount: UInt64(segments.count), accumulator: acc)
		return ConstantTime.equals(recomputed, expected)
	}

	private func xor(_ lhs: [UInt8], _ rhs: [UInt8]) -> [UInt8] {
		precondition(lhs.count == rhs.count)
		var out = lhs
		for i in out.indices { out[i] ^= rhs[i] }
		return out
	}
}
