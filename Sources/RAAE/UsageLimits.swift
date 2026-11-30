import Foundation

/// Per-key encryption budget derived from the suite + geometry (draft-sullivan-cfrg-raae-04
/// §5.8).
///
/// All limits are expressed as **base-2 logarithms** so the astronomically large bounds
/// never need to be formed as an `Int`. raae-04 §5.8.5 makes tracking a MUST:
/// applications must freeze an object before a per-key, per-object, or aggregate budget is
/// exceeded — the CEK cannot be rotated in place, so continued writing needs a new
/// object under a fresh CEK. The SEAL engine's writer meters these bounds with hard caps;
/// a host driving the core directly owns the accounting.
///
/// Whatever drives the writer, two things stay with the host: the allocation of the
/// aggregate target across all its objects and keys (§5.8.2: "Only the consuming
/// protocol can see that scope"), and metering verification attempts, whose blocks
/// §5.8.7.4 counts in `L_obj` but "which the encryptor does not observe".
public struct UsageBudget: Equatable, Sendable {
	/// `log2` of allowed segment encryptions per **epoch key**: the random-nonce
	/// collision pool (§5.8.7.1) in random mode, or the structural cap `r` (2^r segment
	/// indices per epoch key) in write-once derived mode with a non-MRAE AEAD. A
	/// derived-nonce MRAE AEAD has no per-key figure: §5.8.4 says the per-object rule
	/// "takes the place of that budget", so this is 64, which the engine treats as
	/// unbounded, and ``workloadLimit`` governs.
	public let perEpochKeyLog2: Int
	/// Distinct epoch keys per `payload_key` should stay below `2^this` (128-bit-key
	/// epoch-key-collision floor); `nil` for ≥ 256-bit keys. Advisory ceiling on
	/// object size, not a per-encryption budget.
	public let maxEpochKeysLog2: Int?
	/// Derived-nonce MRAE only: the object-scoped data-volume limit on
	/// `L_obj * B_obj`, from `C * L_obj * B_obj <= 2^(128 - A)` with `C = 102` for
	/// AES-GCM-SIV and `A` the advantage target (raae-04 §5.8.7.4: "freezes the
	/// object before the term exceeds 2^96", the term at 2^-32). `nil` for every
	/// other suite and mode.
	public let workloadLimit: UInt128?

	/// Accounted blocks of one segment encryption, for the derived-nonce MRAE
	/// workload: `ceil(|M|/16) + ceil(|segment_aad|/16) + 1`, counting the
	/// plaintext, the encoded segment AAD actually handed to the AEAD (not the
	/// caller's `A_i`), and the length block. This formula is this package's
	/// conservative reading; the draft defers block accounting to its cited analysis.
	public static func accountedBlocks(plaintextByteCount: Int, segmentAADByteCount: Int)
		-> UInt64
	{
		func blocks(_ count: Int) -> UInt64 { (UInt64(max(count, 0)) + 15) / 16 }
		return blocks(plaintextByteCount) + blocks(segmentAADByteCount) + 1
	}
}

extension PayloadSchedule {
	/// The usage budget for this message's suite + geometry, at a target advantage of
	/// `2^-advantageLog2` (default `2^-32`, matching the draft's tables).
	public func usageBudget(advantageLog2: Int = 32) -> UsageBudget {
		let nn = aead.nonceLength
		let is128BitKey = aead.keyLength == 16
		let maxEpochKeys = is128BitKey ? 48 : nil

		switch payloadInfo.nonceMode {
		case .random:
			// P(coll) ≤ q^2 / 2^(8·Nn+1) ⇒ q_max = 2^((8·Nn+1−A)/2).
			let perEpoch = max(0, (8 * nn + 1 - advantageLog2) / 2)
			return UsageBudget(
				perEpochKeyLog2: perEpoch, maxEpochKeysLog2: maxEpochKeys,
				workloadLimit: nil)
		case .derived:
			guard aead.isMRAE else {
				// A non-MRAE AEAD in derived mode is only constructible under the
				// write-once profile, so the budget *is* the discipline: at most the 2^r
				// segment indices an epoch key covers (`perEpochKeyLog2 = r`), each
				// encrypted once by the writer. Nonces are distinct by construction, so
				// no birthday term applies.
				return UsageBudget(
					perEpochKeyLog2: Int(payloadInfo.epochLength),
					maxEpochKeysLog2: maxEpochKeys, workloadLimit: nil)
			}
			// C = 102 for AES-GCM-SIV (POLYVAL, c = 1.5), raae-04 §5.8.7.4:
			// C * L_obj * B_obj <= 2^(128 - A). A is clamped so the shift is defined.
			let exponent = 128 - min(max(advantageLog2, 1), 128)
			return UsageBudget(
				perEpochKeyLog2: 64, maxEpochKeysLog2: maxEpochKeys,
				workloadLimit: (UInt128(1) << UInt128(exponent)) / 102)
		}
	}
}
