import Crypto

/// Epoch digest tree snapshot authenticator (`snap_id = 0x0003`),
/// draft-sullivan-seal-concrete-01 §5.3: each epoch's segment leaves fold into one keyed
/// head, and the heads fold into the keyed snapshot.
///
/// Its ordering is strict, and this package always sets the ciphertext digest with it, so
/// a snapshot authenticated outside the object fixes every segment's ciphertext even
/// against someone who holds the CEK (seal-concrete-01 §6.3).
///
/// Covers derived nonce mode with an empty `A_i`, where `segment_aad` is empty (raae-04
/// §4.4.2) and so contributes nothing to a leaf.
package struct EpochDigestTree {
	let schedule: PayloadSchedule

	package init(schedule: PayloadSchedule) {
		self.schedule = schedule
	}

	/// The leaf of raae-04 §4.7.2 in derived nonce mode with an empty `A_i`:
	/// `LH(ct_i) || tag_i || uint64((i << 1) | is_final)`.
	package func leaf(
		at position: SegmentPosition, ciphertextDigest: [UInt8], tag: [UInt8]
	) -> [UInt8] {
		// As for the derived nonce: a larger index would lose its top bit and give the leaf
		// of `index - 2^63`.
		precondition(position.index < 1 << 63)
		return ciphertextDigest + tag
			+ Bytes.uint64((position.index << 1) | (position.isFinal ? 1 : 0))
	}

	/// The epoch heads `d_0 ... d_{n_ep-1}` over every leaf of the object in index order.
	package func heads(leaves: [[UInt8]]) -> [[UInt8]] {
		// `2^r` reaches 2^63, past `Int.max`.
		let epochSize = Int(clamping: UInt64(1) << schedule.payloadInfo.epochLength)
		return stride(from: 0, to: leaves.count, by: epochSize).map { start in
			let epoch = Array(leaves[start...].prefix(epochSize))
			return value(
				label: Label.snapEpoch, count: UInt64(epoch.count),
				run: schedule.kdf.encode(epoch))
		}
	}

	/// The keyed snapshot over the epoch heads and `n_seg`.
	package func keyedSnapshot(segmentCount: UInt64, heads: [[UInt8]]) -> [UInt8] {
		value(
			label: Label.snapEpochRoot, count: segmentCount, run: Array(heads.joined()))
	}

	/// The one shape of every keyed value of the tree (seal-concrete-01 §5.2):
	/// `KDF(protocol_id, label, [snap_key],
	/// [...payload_info, commitment, uint64(count), LH(run)], Nh)`.
	private func value(label: [UInt8], count: UInt64, run: [UInt8]) -> [UInt8] {
		schedule.kdf.derive(
			protocolID: schedule.protocolID, label: label, ikm: schedule.snapKey,
			info: schedule.payloadInfo.kdfInfoElements + [
				schedule.commitment, Bytes.uint64(count),
				schedule.kdf.longHash(run),
			],
			outputLength: schedule.kdf.outputSize)
	}
}
