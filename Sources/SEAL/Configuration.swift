import Crypto
import RAAE

/// Errors raised by the SEAL engine layer (the core's typed errors — `ScheduleError`,
/// `SegmentError`, `AEADError`, `CommitmentError` — propagate unchanged where the
/// engine delegates).
public enum SEALError: Error, Equatable {
	/// Writer used after ``SEALWriter/finalize()``.
	case alreadyFinalized
	/// The index was already written. The engine writes each index exactly once —
	/// under `SEAL-RO-v1` that is the normative write-once rule; under `SEAL-RW-v1`
	/// in-place rewrite belongs to ``SEALRewriter``, which also rebinds the
	/// snapshot.
	case duplicateSegmentIndex(UInt64)
	/// A final segment (`is_final = 1`) was already written at `existing`.
	case duplicateFinalSegment(existing: UInt64, new: UInt64)
	/// `finalize()` on a non-empty object whose highest index is not the (unique)
	/// final segment.
	case malformedFinality(finalIndex: UInt64?, maxIndex: UInt64)
	/// The per-epoch-key encryption budget would be exceeded. Always a hard
	/// stop: the engine has no warn mode.
	case epochBudgetExceeded(epochIndex: UInt64, limitLog2: Int)
	/// The header's `payload_info` disagrees with this configuration (everything but
	/// the per-object salt must match).
	case headerMismatch
	/// ``SEALReader/verifySnapshot(_:segments:)`` on a profile without a snapshot
	/// authenticator (`SEAL-RO-v1` pins `snap_id 0x0000`).
	case noSnapshotAuthenticator
	/// SnapVerify failed: the presented segment set is not the one the writer last
	/// recorded (added/dropped/modified segment, or a count change).
	case snapshotMismatch
	/// The presented set's positions are structurally malformed: a duplicate index, a
	/// gap in `0..n_seg-1`, no final segment, more than one, a final segment that is not
	/// the highest index, or no segments at all without a snapshot authenticator.
	case incompleteSegmentSet
	/// A segment's stored-nonce metadata is inconsistent with the configuration's
	/// nonce mode (`Np = Nn` in random mode, `Np = 0` in derived mode).
	case nonceMetadataMismatch
	/// ``SEALConfiguration/resumeWriting(cek:header:snapshot:segments:usageState:globalAssociatedData:)``
	/// on a `SEAL-RO-v1` configuration: "an encryptor under SEAL-RO-v1 MUST NOT
	/// rewrite a segment once it has been written" (seal-concrete-01 §3.2).
	case writeOnceProfileForbidsRewrite
	/// A segment is not in the set that was verified. For `rewrite(_:replacing:)`: its
	/// `(index, tag)` is not in the set the rewriter verified at resume (unknown index,
	/// or a stale copy from before an earlier rewrite of the same index). For
	/// ``SEALAttachmentReader/decrypt(_:ofSegment:)``: its ciphertext is not the one the
	/// trusted reference authenticates at that index, or there is no such segment.
	case segmentNotInVerifiedSet(UInt64)
	/// An attachment's trusted reference is not `32 + 2 * Nh` octets.
	case referenceByteCountMismatch(expected: Int, got: Int)
	/// An attachment's header is not the size its suite and plaintext length give.
	case headerByteCountMismatch(expected: Int, got: Int)
	/// A plaintext length that is negative or too large to lay out as an attachment.
	case unsupportedPlaintextByteCount(Int)
	/// A derived-nonce MRAE encryption would take `L_obj * B_obj` past the object's
	/// workload limit (raae-04 §5.8.7.4). Always a hard stop: the object is frozen.
	case workloadBudgetExceeded
	/// A reduced immutable linear layout operation (seal-concrete-01 §4.5) on a `SEAL-RW-v1`
	/// configuration. The reduction assumes `Np = 0` and `Na = 0`, which only the
	/// immutable profile guarantees, so the stride math does not apply.
	case immutableLayoutRequiresReadOnlyProfile
	/// Fewer bytes than the fixed `salt || commitment` header block.
	case truncatedHeaderBlock(byteCount: Int, required: Int)
	/// Trailing bytes after the last whole segment block are too few to be a segment
	/// (shorter than the AEAD tag), so the object's segmentation is unrecoverable.
	case malformedSegmentation(trailingByteCount: Int)
	/// The leading bytes are not a ``SEALEnvelope`` prefix — most likely a bare stored
	/// object, which carries no magic number.
	case invalidEnvelopeMagic
	/// Fewer bytes than a ``SEALEnvelope`` prefix, or than the prefix the parsed
	/// envelope declared.
	case truncatedEnvelope(byteCount: Int, required: Int)
	/// A ``SEALEnvelope`` prefix in a version this build does not implement.
	case unsupportedEnvelopeVersion(UInt8)
	/// A ``SEALEnvelope`` profile octet other than `0x00` (read-only). The envelope
	/// wraps the immutable layout; `0x01` is reserved for a future read-write one.
	case unsupportedEnvelopeProfile(UInt8)
	/// A `segment_max` outside ``SEALEnvelope/supportedSegmentMaxValues``
	/// (seal-concrete-01 §3.1): either not one SEAL defines, or one the core's looser
	/// raae-04 §4.2.1 rule admits.
	case unsupportedEnvelopeSegmentMax(UInt32)
	/// A `SEAL-RO-v1` object with no segments. With no snapshot authenticator, raae-04
	/// §4.7.4 says such a profile "MUST NOT produce the empty object": an empty object
	/// is indistinguishable from one whose segments were all deleted. The writer
	/// refuses to finalize one, and a zero-segment stored object is rejected on read.
	case emptyImmutableObject
}

/// Parameter presets from the named-instantiation table (draft-sullivan-seal-concrete-01
/// §7, Table 10). Each row fixes the profile, `segment_max`,
/// `nonce_mode`, and epoch length; the cipher suite `(aead_id, kdf_id)` stays
/// caller-chosen, e.g. `SEAL-simple(aead_id, kdf_id)`.
///
/// > Important: every spec instantiation also **binds a serialization layout**
/// > (Table 10: linear for simple/editable, aligned for memory/compact, split for
/// > disk). This package ships one — the reduced immutable linear layout (§4.5 there),
/// > via ``SEALConfiguration/seal(_:cek:globalAssociatedData:)`` — so ``simple``
/// > together with that container is a complete `SEAL-simple(aead_id, kdf_id)`.
/// > The other rows remain *parameter sets*: a host claiming one on the wire must
/// > also implement its bound layout.
///
/// > Note: `SEAL-attachment` is ``SEALAttachment``, a type of its own because its reader
/// > checks each segment against a reference the caller supplies. `SEAL-attachment-small` and
/// > `SEAL-log` need the digest transcript and the append-only profile, which this engine
/// > does not implement.
public enum SEALScheme: CaseIterable, Equatable, Sendable {
	/// `SEAL-simple`: write-once content read whole. `SEAL-RO-v1`, 65536,
	/// derived nonce, epoch_length 32, linear layout in its reduced immutable form
	/// (seal-concrete-01 §4.5 — shipped here, see
	/// ``SEALConfiguration/seal(_:cek:globalAssociatedData:)``).
	case simple
	/// `SEAL-editable`: the basic mutable object. `SEAL-RW-v1`, 65536, random nonce,
	/// epoch_length 16.
	case editable
	/// `SEAL-memory`: in-memory random access. `SEAL-RW-v1`, 16384, random nonce,
	/// epoch_length 16.
	case memory
	/// `SEAL-disk`: per-segment rewrites on stored media. `SEAL-RW-v1`, 16384,
	/// random nonce, epoch_length 16.
	case disk
	/// `SEAL-compact`: aligned random access with no stored nonce (`Np = 0`).
	/// `SEAL-RW-v1`, 16384, derived nonce, epoch_length 16 — requires an MRAE AEAD
	/// (an in-place rewrite reuses the derived nonce).
	case compact

	var profile: SEALProfile {
		self == .simple ? .readOnly : .readWrite
	}
	var segmentMax: UInt32 {
		switch self {
		case .simple, .editable: 65536
		case .memory, .disk, .compact: 16384
		}
	}
	var nonceMode: PayloadInfo.NonceMode {
		switch self {
		case .simple, .compact: .derived
		case .editable, .memory, .disk: .random
		}
	}
	var epochLength: UInt8 {
		self == .simple ? 32 : 16
	}
}

/// A SEAL suite + profile, validated at construction (seal-concrete-01 §3.2): the engine's opaque
/// parameter object. `nonce_mode` and `snap_id` are **not** caller choices — this
/// engine fixes them from the profile and AEAD, within the tuples seal-concrete-01
/// Table 5 admits — so invalid tuples
/// and mode mixing are unrepresentable at this layer (the core additionally enforces
/// the tuple MUST as defense-in-depth).
public struct SEALConfiguration: Sendable {
	public let profile: SEALProfile
	public let aeadID: UInt16
	public let kdfID: UInt16
	/// Maximum segment size in octets; a validated power of two ≥ 4096 (raae-04 §4.2.1).
	public let segmentMax: UInt32
	/// `r ∈ [0, 63]`; each epoch key covers `2^r` consecutive segment indices.
	public let epochLength: UInt8
	/// Derived, not chosen: `SEAL-RO-v1` ⇒ derived; `SEAL-RW-v1` ⇒ derived
	/// for the MRAE suite, random otherwise.
	public let nonceMode: PayloadInfo.NonceMode
	/// Derived, not chosen: `SEAL-RW-v1` ⇒ masked multiset hash,
	/// `SEAL-RO-v1` ⇒ none.
	public var snapID: UInt16 {
		profile == .readOnly ? SnapID.none : SnapID.maskedMultisetHash
	}

	/// The resolved suite backends, validated at init.
	let aead: AEAD
	let kdf: KeyDerivation
	/// Stamped into every ``payloadInfo(salt:)``, so objects and envelopes this
	/// configuration reads or writes follow it. Only `SEALDraft02` sets anything but
	/// `.current`.
	package private(set) var wireRevision: WireRevision = .current

	/// This configuration under another key-schedule revision.
	///
	/// - Throws: `ScheduleError.invalidProfileTuple` unless `revision` is `.current`
	///   or this configuration is the shipped `SEAL-simple` row; see
	///   ``PayloadSchedule/requireRevisionRow(protocolID:payloadInfo:)``.
	package func withWireRevision(_ revision: WireRevision) throws -> SEALConfiguration {
		var copy = self
		copy.wireRevision = revision
		try PayloadSchedule.requireRevisionRow(
			protocolID: profile.protocolID,
			payloadInfo: copy.payloadInfo(salt: [UInt8](repeating: 0, count: 32)))
		return copy
	}

	/// Validates the suite and geometry eagerly; throws the core's typed errors
	/// (`PayloadInfo.ValidationError`, `PayloadSchedule.ScheduleError`).
	public init(
		profile: SEALProfile,
		aeadID: UInt16,
		kdfID: UInt16,
		segmentMax: UInt32 = 65536,
		epochLength: UInt8 = 0
	) throws {
		try self.init(
			profile: profile, aeadID: aeadID, kdfID: kdfID, segmentMax: segmentMax,
			epochLength: epochLength, nonceMode: nil)
	}

	/// A configuration from a named-instantiation row (seal-concrete-01 §7, Table 10):
	/// the scheme fixes profile, `segment_max`, `nonce_mode`, and epoch length; the
	/// cipher suite stays caller-chosen. The row's epoch_length stands under every
	/// cipher suite. `SEAL-compact` requires an MRAE AEAD (its in-place rewrite reuses
	/// the derived nonce) and throws `ScheduleError.derivedModeRequiresMRAE` otherwise.
	public init(scheme: SEALScheme, aeadID: UInt16, kdfID: UInt16) throws {
		try self.init(
			profile: scheme.profile, aeadID: aeadID, kdfID: kdfID,
			segmentMax: scheme.segmentMax,
			epochLength: scheme.epochLength,
			nonceMode: scheme.nonceMode)
	}

	/// Designated initializer. `nonceMode: nil` derives the mode from the profile and
	/// AEAD (RO ⇒ derived; RW ⇒ derived for an MRAE AEAD, random otherwise); an
	/// explicit mode (a Table 10 row) is validated against seal-concrete-01 Table 5 —
	/// `SEAL-RW-v1` permits a derived nonce only with an MRAE AEAD.
	init(
		profile: SEALProfile, aeadID: UInt16, kdfID: UInt16, segmentMax: UInt32,
		epochLength: UInt8, nonceMode: PayloadInfo.NonceMode?
	) throws {
		guard let aead = SuiteRegistry.aead(id: aeadID) else {
			throw PayloadSchedule.ScheduleError.unsupportedAEAD(aeadID)
		}
		guard let kdf = SuiteRegistry.kdf(id: kdfID) else {
			throw PayloadSchedule.ScheduleError.unsupportedKDF(kdfID)
		}
		let mode =
			nonceMode ?? ((profile == .readOnly || aead.isMRAE) ? .derived : .random)
		// seal-concrete-01 §3.2, Table 5: RO pins derived; RW admits derived only with an
		// MRAE AEAD.
		if profile == .readOnly, mode != .derived {
			throw PayloadSchedule.ScheduleError.invalidProfileTuple(
				nonceMode: mode, snapID: SnapID.none)
		}
		if profile == .readWrite, mode == .derived, !aead.isMRAE {
			throw PayloadSchedule.ScheduleError.derivedModeRequiresMRAE(aeadID)
		}
		self.profile = profile
		self.aeadID = aeadID
		self.kdfID = kdfID
		self.segmentMax = segmentMax
		self.epochLength = epochLength
		self.nonceMode = mode
		self.aead = aead
		self.kdf = kdf
		// Validate the geometry through the core's own checks (salt is per-object;
		// use a placeholder of the correct length for the template validation).
		try payloadInfo(salt: [UInt8](repeating: 0, count: 32)).validate()
	}

	/// The `payload_info` this configuration produces for a given per-object salt.
	/// Public so a host that persists only `(salt, commitment)` can reconstruct the
	/// ``SealedObjectHeader``.
	public func payloadInfo(salt: [UInt8]) -> PayloadInfo {
		var info = PayloadInfo(
			aeadID: aeadID, segmentMax: segmentMax, kdfID: kdfID, snapID: snapID,
			nonceMode: nonceMode, epochLength: epochLength, salt: salt)
		info.wireRevision = wireRevision
		return info
	}

	/// Generate a fresh 32-octet CEK (raae-04 §4.2.4) from the system CSPRNG.
	///
	/// - Note: the CEK is a `SymmetricKey`, held in zeroizing storage and scrubbed
	///   when the last reference is released — a host persisting CEKs long-term
	///   should manage that storage itself.
	public static func generateCEK() -> SymmetricKey {
		SymmetricKey(size: .bits256)
	}
}
