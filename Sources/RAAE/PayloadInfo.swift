import Foundation

/// Per-message parameters bound into the key schedule (draft-sullivan-cfrg-raae-04
/// §4.4.1, payload_info).
///
/// Wire layout (each element is also `frame()`d individually when fed to the KDF):
/// ```
/// aead_id(uint16) | segment_max(uint32) | kdf_id(uint16) | snap_id(uint16) |
/// segment_commitment(uint8) | nonce_mode(uint8) | epoch_length(uint8) | salt(32)
/// ```
public struct PayloadInfo: Equatable, Sendable {
	/// Nonce construction (raae-04 Table 5).
	public enum NonceMode: UInt8, Equatable, Sendable {
		case random = 0x00
		case derived = 0x01
	}

	public var aeadID: UInt16
	public var segmentMax: UInt32
	public var kdfID: UInt16
	public var snapID: UInt16
	public var nonceMode: NonceMode
	/// `r ∈ [0, 63]`; each epoch covers `2^r` consecutive segments.
	public var epochLength: UInt8
	/// Per-content salt, exactly 32 octets. Must be unique per object under a given
	/// CEK: two objects sharing `(CEK, payload_info)` — salt included — share their
	/// entire key schedule, making segments (or whole objects) mutually substitutable
	/// with valid commitments and snapshots. Generate fresh random octets per object.
	public var salt: [UInt8]
	/// Selects the `payload_info` encoding. Always `.current` through the public
	/// initializer. Only `.current` carries `segment_commitment`.
	package var wireRevision: WireRevision = .current

	public init(
		aeadID: UInt16,
		segmentMax: UInt32,
		kdfID: UInt16,
		snapID: UInt16,
		nonceMode: NonceMode,
		epochLength: UInt8,
		salt: [UInt8]
	) {
		self.aeadID = aeadID
		self.segmentMax = segmentMax
		self.kdfID = kdfID
		self.snapID = snapID
		self.nonceMode = nonceMode
		self.epochLength = epochLength
		self.salt = salt
	}

	public enum ValidationError: Error, Equatable {
		case saltLength(Int)
		case segmentMaxNotPowerOfTwo(UInt32)
		case segmentMaxTooSmall(UInt32)
		case epochLengthOutOfRange(UInt8)
	}

	/// Validate the constraints from raae-04 §4.2.1 (`segment_max`) and §4.4.1 (salt,
	/// `epoch_length`).
	public func validate() throws {
		guard salt.count == 32 else { throw ValidationError.saltLength(salt.count) }
		guard segmentMax >= 4096 else {
			throw ValidationError.segmentMaxTooSmall(segmentMax)
		}
		guard segmentMax & (segmentMax - 1) == 0 else {
			throw ValidationError.segmentMaxNotPowerOfTwo(segmentMax)
		}
		guard epochLength < 64 else {
			throw ValidationError.epochLengthOutOfRange(epochLength)
		}
	}

	/// The ordered list of elements the KDF frames individually as `info`: the eight
	/// raae-04 §4.4.1 elements, or under `.draft02SealSimple` the seven without
	/// `segment_commitment`.
	///
	/// `segment_commitment` follows from `snap_id`, so an invalid pair cannot be written
	/// down: this package always sets it with the epoch digest tree, its one strict
	/// authenticator, and "a linear authenticator with the ciphertext digest set is one
	/// such invalid tuple" (seal-concrete-01 §3.2).
	var kdfInfoElements: [[UInt8]] {
		var elements: [[UInt8]] = [
			Bytes.uint16(Int(aeadID)),
			Bytes.uint32(segmentMax),
			Bytes.uint16(Int(kdfID)),
			Bytes.uint16(Int(snapID)),
		]
		if wireRevision == .current {
			elements.append([snapID == SnapID.epochDigestTree ? 0x01 : 0x00])
		}
		elements += [[nonceMode.rawValue], [epochLength], salt]
		return elements
	}

	/// The concatenated on-the-wire encoding, unframed: 45 octets, or 44 under the
	/// package-only draft-02 revision.
	public var wireBytes: [UInt8] {
		kdfInfoElements.flatMap { $0 }
	}
}
