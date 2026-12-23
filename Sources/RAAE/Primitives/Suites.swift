import Foundation

/// Resolves an `aead_id` / `kdf_id` (seal-concrete-01 Tables 1 and 2) to concrete
/// backends. Only the suites this package implements are registered; any other
/// identifier resolves to `nil`.
public enum SuiteRegistry {
	/// Resolve an AEAD by `aead_id`, or `nil` if unsupported in this build.
	public static func aead(id: UInt16) -> AEAD? {
		switch id {
		case 0x0001: AESGCM(id: 0x0001, keyLength: 16)
		case 0x0002: AESGCM(id: 0x0002, keyLength: 32)
		case 0x001D: ChaCha20Poly1305()
		case 0x001F: AES256GCMSIV()
		default: nil
		}
	}

	/// Resolve a KDF by `kdf_id`, or `nil` if unsupported in this build.
	public static func kdf(id: UInt16) -> KeyDerivation? {
		switch id {
		case 0x0001: makeHKDFSHA256()
		case 0x0002: makeHKDFSHA384()
		case 0x0003: makeHKDFSHA512()
		default: nil
		}
	}

	/// Whether a `snap_id` is a supported code point. There is no snapshot backend
	/// type to resolve — ``MaskedMultisetHash`` is the only authenticator — so unlike
	/// ``aead(id:)``/``kdf(id:)`` this is a validity predicate rather than a factory.
	/// seal-concrete-01 Table 3 also defines `snap_id` 0x0002 (digest transcript) and 0x0003
	/// (epoch digest tree); this build implements neither, so both are unknown here and
	/// `PayloadSchedule.init` rejects them as `unsupportedSnapID`.
	public static func isKnownSnapID(_ id: UInt16) -> Bool {
		id == SnapID.none || id == SnapID.maskedMultisetHash
	}
}

/// `snap_id` code points (seal-concrete-01 Table 3). Only the two implemented here are
/// named; the table also defines 0x0002 (digest transcript) and 0x0003 (epoch digest tree),
/// which are unimplemented and rejected by ``SuiteRegistry/isKnownSnapID(_:)``.
public enum SnapID {
	/// No snapshot authenticator.
	public static let none: UInt16 = 0x0000
	/// Masked multiset hash (seal-concrete-01 §5.1).
	public static let maskedMultisetHash: UInt16 = 0x0001
	/// Epoch digest tree (seal-concrete-01 §5.3). Valid here only under `SEAL-RO-v1`;
	/// the SEAL product's `SEALAttachment` computes and checks its snapshot.
	public static let epochDigestTree: UInt16 = 0x0003
}

/// Profile protocol identifiers (seal-concrete-01 §3.2, Table 5).
public enum ProtocolID {
	/// Immutable profile.
	public static let immutable = Bytes.ascii("SEAL-RO-v1")
	/// Mutable (rewritable) profile.
	public static let mutable = Bytes.ascii("SEAL-RW-v1")
	/// Append-only profile (seal-concrete-01 Table 5). Named only so the schedule can
	/// refuse it: this package implements none of its append discipline.
	static let appendOnly = Bytes.ascii("SEAL-AO-v1")
}

/// Schedule + snapshot label strings: raae-04 §4.4.3 Table 4 for the key schedule, and
/// seal-concrete-01 §5.1 for the masked multiset hash's three.
enum Label {
	/// Profile AAD label, bound as the first element of every segment AAD (raae-04
	/// §4.4.2); seal-concrete-01 §3.1 fixes its value.
	static let aadLabel = Bytes.ascii("SEAL-DATA")
	static let commit = Bytes.ascii("commit")
	static let payloadKey = Bytes.ascii("payload_key")
	static let snapKey = Bytes.ascii("snap_key")
	static let nonceBase = Bytes.ascii("nonce_base")
	static let epochKey = Bytes.ascii("epoch_key")
	static let accContrib = Bytes.ascii("acc_contrib")
	static let snapAcc = Bytes.ascii("snap_acc")
	static let accMask = Bytes.ascii("acc_mask")
}
