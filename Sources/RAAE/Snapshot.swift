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

/// Masked multiset hash snapshot authenticator (`snap_id = 0x0001`), draft-sullivan-seal-concrete-01
/// §5.1.
///
/// The keyed snapshot is `Nh` octets: a MAC under `snap_key` over `(n_seg, acc)`, where
/// `acc` is the XOR of the per-segment contributions. A writer additionally publishes
/// `wrapped_acc`, the accumulator behind a mask derived from the snapshot. The
/// accumulator is order-independent and updates in O(1) on rewrite. The unmasked
/// accumulator and the contributions never leave the package: seal-concrete-01 §5.1 says
/// a writer "MUST NOT surface any unmasked accumulator it holds ... or any contribution
/// value".
public struct MaskedMultisetHash {
	public let protocolID: [UInt8]
	public let kdf: KeyDerivation
	/// Snapshot key (`snap_key`). Internal + zeroizing; raae-04 §5.7: "not exposed through the interface".
	let snapKey: SymmetricKey

	/// `Nh` — the accumulator/snapshot/mask width.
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
	package func contribution(index: UInt64, tag: [UInt8]) -> [UInt8] {
		kdf.derive(
			protocolID: protocolID, label: Label.accContrib,
			ikm: snapKey, info: [Bytes.uint64(index), tag],
			outputLength: outputSize)
	}

	/// `acc = XOR of contrib(i)` over the supplied segments (order-independent); the
	/// all-zero string for the empty set.
	package func accumulator(segments: [(index: UInt64, tag: [UInt8])]) -> [UInt8] {
		var acc = [UInt8](repeating: 0, count: outputSize)
		for segment in segments {
			acc = xor(acc, contribution(index: segment.index, tag: segment.tag))
		}
		return acc
	}

	/// The keyed snapshot: `KDF(protocol_id, "snap_acc", [snap_key],
	/// [uint64(n_seg), acc], Nh)`. Takes the raw accumulator, which the spec forbids
	/// surfacing, so it stays inside the package.
	package func keyedSnapshot(segmentCount: UInt64, accumulator: [UInt8]) -> [UInt8] {
		kdf.derive(
			protocolID: protocolID, label: Label.snapAcc,
			ikm: snapKey, info: [Bytes.uint64(segmentCount), accumulator],
			outputLength: outputSize)
	}

	/// `acc_mask(n_seg, snapshot) = KDF(protocol_id, "acc_mask", [snap_key],
	/// [uint64(n_seg), snapshot], Nh)`.
	private func accMask(segmentCount: UInt64, keyedSnapshot: [UInt8]) -> [UInt8] {
		kdf.derive(
			protocolID: protocolID, label: Label.accMask,
			ikm: snapKey, info: [Bytes.uint64(segmentCount), keyedSnapshot],
			outputLength: outputSize)
	}

	/// The state a writer publishes for the current set: the keyed snapshot, and
	/// `wrapped_acc = acc XOR acc_mask(n_seg, keyedSnapshot)`, which a layout stores
	/// as this authenticator's aux region.
	package func publishedState(segmentCount: UInt64, accumulator: [UInt8])
		-> (keyedSnapshot: [UInt8], wrappedAccumulator: [UInt8])
	{
		let snapshot = keyedSnapshot(segmentCount: segmentCount, accumulator: accumulator)
		let mask = accMask(segmentCount: segmentCount, keyedSnapshot: snapshot)
		return (snapshot, xor(accumulator, mask))
	}

	/// O(1) rewrite update: remove the old contribution and add the new one. The
	/// segment count is unchanged. Operates on (and returns) the raw accumulator.
	package func rewrittenAccumulator(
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

	/// `SnapVerify`: recompute the keyed snapshot over the present segments and compare
	/// it, constant-time, to the published `Nh`-octet value. `n_seg` is the number of
	/// segments supplied; `wrapped_acc` plays no part. The supplied indices must be
	/// exactly `0..n_seg-1`, each once (raae-04 §4.7.1, SnapVerify step 2); any other
	/// set fails.
	///
	/// - Note: verification proves the presented set matches the snapshot, not that the
	///   snapshot is current — a complete old `(segments, snapshot)` pair replays.
	///   Freshness/rollback protection is the host's obligation: bind the snapshot to a
	///   version, or store it authenticated out of band.
	public func verify(snapshot expected: [UInt8], segments: [(index: UInt64, tag: [UInt8])])
		-> Bool
	{
		let indices = Set(segments.map(\.index))
		guard indices.count == segments.count,
			indices.allSatisfy({ $0 < UInt64(segments.count) })
		else { return false }
		let acc = accumulator(segments: segments)
		let recomputed = keyedSnapshot(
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
