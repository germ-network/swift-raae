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
		fatalError("unimplemented")
	}

	/// The epoch heads `d_0 ... d_{n_ep-1}` over every leaf of the object in index order.
	package func heads(leaves: [[UInt8]]) -> [[UInt8]] {
		fatalError("unimplemented")
	}

	/// The keyed snapshot over the epoch heads and `n_seg`.
	package func keyedSnapshot(segmentCount: UInt64, heads: [[UInt8]]) -> [UInt8] {
		fatalError("unimplemented")
	}
}
