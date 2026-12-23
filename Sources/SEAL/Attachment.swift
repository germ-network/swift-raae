import Crypto
import Foundation
import RAAE

/// `SEAL-attachment(aead_id, kdf_id)` (draft-sullivan-seal-concrete-01 §7, Table 10):
/// write-once content whose segments a reader checks and opens one at a time.
///
/// Sealing returns a ``SealedAttachment``: the object to store, and apart from it the
/// reference that authenticates it. Carry the reference in an authenticated message. A
/// reader checks every segment against that reference, never against what the object says
/// about itself, so nobody can substitute other content, not even someone who holds the
/// CEK.
///
/// The row fixes `SEAL-RO-v1`, `segment_max` 65536, a derived nonce, `epoch_length` 10,
/// the epoch digest tree with the ciphertext digest, and the aligned layout. What
/// seal-concrete-01 §4 leaves to the consuming protocol is described on
/// ``SEALAttachmentGeometry``.
public struct SEALAttachment: Sendable {
	let aead: AEAD
	let kdf: KeyDerivation
	let segmentMax: UInt32
	let epochLength: UInt8

	/// Creates the scheme for a cipher suite.
	///
	/// - Throws: `ScheduleError.unsupportedAEAD` or `ScheduleError.unsupportedKDF`.
	public init(aeadID: UInt16, kdfID: UInt16) throws {
		try self.init(aeadID: aeadID, kdfID: kdfID, segmentMax: 65536, epochLength: 10)
	}

	/// Smaller parameters than the row's let tests reach several epochs and slot
	/// boundaries with small blobs.
	init(aeadID: UInt16, kdfID: UInt16, segmentMax: UInt32, epochLength: UInt8) throws {
		guard let aead = SuiteRegistry.aead(id: aeadID) else {
			throw PayloadSchedule.ScheduleError.unsupportedAEAD(aeadID)
		}
		guard let kdf = SuiteRegistry.kdf(id: kdfID) else {
			throw PayloadSchedule.ScheduleError.unsupportedKDF(kdfID)
		}
		self.aead = aead
		self.kdf = kdf
		self.segmentMax = segmentMax
		self.epochLength = epochLength
	}

	/// The byte map of the object that holds a plaintext of the given length.
	///
	/// Cap a length that comes from someone else before you fetch or allocate by it.
	///
	/// - Throws: ``SEALError/unsupportedPlaintextByteCount(_:)`` for a negative length, or
	///   one above `Int.max / 2`.
	public func geometry(plaintextByteCount: Int) throws -> SEALAttachmentGeometry {
		fatalError("unimplemented")
	}

	/// Seals a whole plaintext under a fresh salt.
	///
	/// - Parameter globalAssociatedData: the raAE `G` (raae-04 §4.6): bound into the
	///   commitment, never stored, and supplied again to open.
	public func seal(
		_ plaintext: Data, cek: SymmetricKey, globalAssociatedData: Data = Data()
	) throws -> SealedAttachment {
		try seal(
			plaintext, cek: cek, globalAssociatedData: globalAssociatedData,
			salt: randomBytes(count: 32))
	}

	/// The same object under a pinned salt, so a known-answer test can compare bytes.
	func seal(
		_ plaintext: Data, cek: SymmetricKey, globalAssociatedData: Data, salt: [UInt8]
	) throws -> SealedAttachment {
		fatalError("unimplemented")
	}

	/// Verifies an object's header against a trusted reference and returns a reader that opens
	/// its segments.
	///
	/// - Parameters:
	///   - trustedReference: ``SealedAttachment/reference`` from an authenticated source,
	///     never from the object.
	///   - plaintextByteCount: the plaintext's length. A wrong one fails here.
	///   - header: the object's first ``SEALAttachmentGeometry/headerByteCount`` octets.
	/// - Throws: `CommitmentError.commitmentMismatch` for a wrong key, suite or
	///   `globalAssociatedData`; ``SEALError/snapshotMismatch`` when anything in the
	///   header, or the segment count, is not what the reference authenticates;
	///   ``SEALError/referenceByteCountMismatch(expected:got:)`` and
	///   ``SEALError/headerByteCountMismatch(expected:got:)`` for a wrong size.
	public func startDecryption(
		cek: SymmetricKey, trustedReference: Data, plaintextByteCount: Int, header: Data,
		globalAssociatedData: Data = Data()
	) throws -> SEALAttachmentReader {
		fatalError("unimplemented")
	}
}

/// What ``SEALAttachment/seal(_:cek:globalAssociatedData:)`` returns.
public struct SealedAttachment: Equatable, Sendable {
	/// `salt || commitment || keyed snapshot`, which authenticates the object to a reader
	/// that gets it from an authenticated source.
	///
	/// The object's header (seal-concrete-01 §4.2) starts with the same octets.
	public let reference: Data
	/// The object to store, in the layout ``SEALAttachmentGeometry`` describes.
	public let object: Data
}

/// Opens the segments of one attachment, in any order, as their ciphertext arrives.
///
/// Every value it checks a segment against was verified against the trusted reference.
public struct SEALAttachmentReader {
	public let geometry: SEALAttachmentGeometry
	let schedule: PayloadSchedule
	/// Each segment's verified `LH(ct_i) || tag_i`, in index order.
	let entries: [[UInt8]]

	/// Checks one segment's ciphertext against the trusted reference and decrypts it.
	///
	/// - Parameter ciphertext: the object's octets at
	///   ``SEALAttachmentGeometry/ciphertextRange(ofSegment:)``.
	/// - Throws: ``SEALError/segmentNotInVerifiedSet(_:)`` when the ciphertext is not the
	///   one the reference authenticates at `index`, or there is no such segment;
	///   `AEADError.authenticationFailure` when it is, but was not sealed under this key.
	public func decrypt(_ ciphertext: Data, ofSegment index: UInt64) throws -> Data {
		fatalError("unimplemented")
	}
}
