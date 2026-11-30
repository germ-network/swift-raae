/// Which draft revision's key schedule an object is derived under.
///
/// The public surface of this package implements draft-sullivan-cfrg-raae-04 and
/// draft-sullivan-seal-concrete-01 only. `draft02SealSimple` exists so the `SEALDraft02`
/// product can keep reading and writing objects that shipped clients produced under
/// draft-sullivan-cfrg-raae-02: there `payload_info` has no `segment_commitment`
/// element, and nothing else in the `SEAL-simple` derivation differs. After `snap_id`
/// the -02 encoding frames elements of lengths 1, 1, 32 where -04 frames 1, 1, 1, 32,
/// so the two KDF inputs never coincide and no object derives the same keys under
/// both.
///
/// Package-scoped so that no public API offers the legacy derivation outside the
/// `SEALDraft02` product.
package enum WireRevision: Equatable, Sendable {
	/// draft-sullivan-cfrg-raae-04 / draft-sullivan-seal-concrete-01.
	case current
	/// draft-sullivan-cfrg-raae-02, restricted to the shipped `SEAL-simple` row:
	/// `SEAL-RO-v1`, `segment_max` 65536, derived nonce, epoch_length 32,
	/// `snap_id 0x0000`.
	case draft02SealSimple
}
