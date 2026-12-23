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
	/// boundaries with small objects.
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
		// `segment_max` is at least 4096, so the header of a plaintext this large is a few
		// percent of it, and nothing below can overflow.
		guard (0...Int.max / 2).contains(plaintextByteCount) else {
			throw SEALError.unsupportedPlaintextByteCount(plaintextByteCount)
		}
		let segmentMax = Int(segmentMax)
		func slot(_ count: Int) -> Int {
			(segmentMax - headerByteCount(segmentCount: count) % segmentMax)
				% segmentMax
		}
		func fillsSlot(_ count: Int) -> Bool {
			let slot = slot(count)
			// All but the last segment hold this much, and the last must not be empty. It is
			// negative for a lone segment, which may be.
			let beforeLast = slot + (count - 2) * segmentMax
			return slot > 0 && beforeLast < plaintextByteCount
				&& plaintextByteCount <= beforeLast + segmentMax
		}
		// A slot is shorter than a full segment, so filling it takes at most one segment
		// more than full segments would.
		let fewest = max(1, (plaintextByteCount + segmentMax - 1) / segmentMax)
		let filled = [fewest, fewest + 1].first(where: fillsSlot)
		let count = filled ?? fewest
		let header = headerByteCount(segmentCount: count)
		let ciphertextOffset = filled == nil ? header + slot(count) : header
		return SEALAttachmentGeometry(
			segmentCount: UInt64(count),
			objectByteCount: ciphertextOffset + plaintextByteCount,
			headerByteCount: header,
			ciphertextOffset: ciphertextOffset,
			firstSegmentByteCount: min(
				plaintextByteCount, filled == nil ? segmentMax : slot(count)),
			segmentMax: segmentMax)
	}

	/// seal-concrete-01 §4.5, `snap_id 0x0003`:
	/// `32 + commitment_length + Nh + n_ep * Nh + (Nh + Nt) * n_seg`.
	private func headerByteCount(segmentCount: Int) -> Int {
		let epochCount = (segmentCount - 1) >> Int(epochLength) + 1
		return referenceByteCount + epochCount * kdf.outputSize
			+ segmentCount * (kdf.outputSize + aead.tagLength)
	}

	/// `salt || commitment || keyed snapshot`.
	private var referenceByteCount: Int { 32 + 2 * kdf.outputSize }

	private func payloadInfo(salt: [UInt8]) -> PayloadInfo {
		PayloadInfo(
			aeadID: aead.id, segmentMax: segmentMax, kdfID: kdf.id,
			snapID: SnapID.epochDigestTree, nonceMode: .derived,
			epochLength: epochLength, salt: salt)
	}

	/// Seals a whole plaintext under a fresh salt.
	///
	/// - Parameter globalAssociatedData: the raAE `G` (raae-04 §4.6): bound into the
	///   commitment, never stored, and supplied again to open.
	/// - Throws: `ScheduleError.invalidCEKLength` for a CEK that is not 32 octets.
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
		let geometry = try geometry(plaintextByteCount: plaintext.count)
		let schedule = try PayloadSchedule(
			protocolID: ProtocolID.immutable, cek: cek,
			payloadInfo: payloadInfo(salt: salt),
			globalAssociatedData: Array(globalAssociatedData))
		let tree = EpochDigestTree(schedule: schedule)
		// One pass over the indices under a salt of its own is the write-once discipline
		// the derived nonce rests on.
		var encryptor = MeteredEncryptor(
			schedule: schedule, nonceMode: .derived, advantageLog2: 32)

		var object = Data(capacity: geometry.objectByteCount)
		// The header needs every segment's digest, so its place is held until the end.
		object.append(Data(count: geometry.ciphertextOffset))
		var entries: [UInt8] = []
		var leaves: [[UInt8]] = []
		for index in 0..<geometry.segmentCount {
			let range = geometry.plaintextRange(ofSegment: index)!
			let position = geometry.position(ofSegment: index)
			let segment = try encryptor.encrypt(
				Array(plaintext.dropFirst(range.lowerBound).prefix(range.count)),
				at: position, associatedData: [])
			let ciphertext = Array(segment.ciphertext.dropLast(aead.tagLength))
			let digest = kdf.longHash(ciphertext)
			let tag = segment.tag(length: aead.tagLength)
			object.append(contentsOf: ciphertext)
			entries += digest + tag
			leaves.append(tree.leaf(at: position, ciphertextDigest: digest, tag: tag))
		}
		let heads = tree.heads(leaves: leaves)
		let reference = Data(
			salt + schedule.commitment
				+ tree.keyedSnapshot(
					segmentCount: geometry.segmentCount, heads: heads))
		let header = reference + Array(heads.joined()) + entries
		// Another length would shift every segment.
		precondition(header.count == geometry.headerByteCount)
		object.replaceSubrange(0..<header.count, with: header)
		return SealedAttachment(reference: reference, object: object)
	}

	/// Verifies an object's header against a trusted reference and returns a reader that opens
	/// its segments.
	///
	/// - Parameters:
	///   - trustedReference: ``SealedAttachment/reference`` from an authenticated source,
	///     never from the object.
	///   - plaintextByteCount: the plaintext's length. A wrong one that changes the
	///     segment count fails here; one that keeps the count fails at the first or last
	///     segment.
	///   - header: the object's first ``SEALAttachmentGeometry/headerByteCount`` octets.
	/// - Throws: `ScheduleError.invalidCEKLength` for a CEK that is not 32 octets;
	///   `CommitmentError.commitmentMismatch` for a wrong key, `globalAssociatedData` or
	///   suite of the same sizes; ``SEALError/snapshotMismatch`` when anything in the
	///   header, or the segment count, is not what the reference authenticates;
	///   ``SEALError/referenceByteCountMismatch(expected:got:)`` and
	///   ``SEALError/headerByteCountMismatch(expected:got:)`` for a wrong size;
	///   ``SEALError/unsupportedPlaintextByteCount(_:)`` as for
	///   ``geometry(plaintextByteCount:)``.
	public func startDecryption(
		cek: SymmetricKey, trustedReference: Data, plaintextByteCount: Int, header: Data,
		globalAssociatedData: Data = Data()
	) throws -> SEALAttachmentReader {
		let geometry = try geometry(plaintextByteCount: plaintextByteCount)
		guard trustedReference.count == referenceByteCount else {
			throw SEALError.referenceByteCountMismatch(
				expected: referenceByteCount, got: trustedReference.count)
		}
		guard header.count == geometry.headerByteCount else {
			throw SEALError.headerByteCountMismatch(
				expected: geometry.headerByteCount, got: header.count)
		}
		let reference = Array(trustedReference)
		let schedule = try PayloadSchedule.startDecrypt(
			protocolID: ProtocolID.immutable, cek: cek,
			payloadInfo: payloadInfo(salt: Array(reference[..<32])),
			publishedCommitment: Array(reference[32..<32 + kdf.outputSize]),
			expectedCommitmentLength: kdf.outputSize,
			globalAssociatedData: Array(globalAssociatedData))

		// header = reference copy || epoch heads || entries
		let entryByteCount = kdf.outputSize + aead.tagLength
		let header = Array(header)
		let entriesStart = header.count - Int(geometry.segmentCount) * entryByteCount
		let entries = stride(from: entriesStart, to: header.count, by: entryByteCount).map {
			Array(header[$0..<$0 + entryByteCount])
		}
		let tree = EpochDigestTree(schedule: schedule)
		let leaves = zip(0..<geometry.segmentCount, entries).map { index, entry in
			tree.leaf(
				at: geometry.position(ofSegment: index),
				ciphertextDigest: Array(entry.prefix(kdf.outputSize)),
				tag: Array(entry.suffix(aead.tagLength)))
		}
		let heads = tree.heads(leaves: leaves)
		let snapshot = tree.keyedSnapshot(segmentCount: geometry.segmentCount, heads: heads)
		// The reference's snapshot authenticates every entry. The object's own copy of the
		// reference and its stored heads add nothing to that, but a reader that relies on
		// them would refuse an object where they differ, so this one does too.
		guard
			ConstantTime.equals(snapshot, Array(reference.suffix(kdf.outputSize))),
			ConstantTime.equals(
				reference + heads.joined(), Array(header[..<entriesStart]))
		else { throw SEALError.snapshotMismatch }
		return SEALAttachmentReader(
			geometry: geometry, schedule: schedule, entries: entries)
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
	/// The byte map of the object this reader opens.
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
		guard let range = geometry.ciphertextRange(ofSegment: index),
			ciphertext.count == range.count
		else { throw SEALError.segmentNotInVerifiedSet(index) }
		var sealed = Array(ciphertext)
		let entry = entries[Int(index)]
		guard
			ConstantTime.equals(
				schedule.kdf.longHash(sealed),
				Array(entry.prefix(schedule.kdf.outputSize)))
		else { throw SEALError.segmentNotInVerifiedSet(index) }
		sealed += entry.suffix(schedule.aead.tagLength)
		return Data(
			try Segment.decryptDerived(
				schedule: schedule, position: geometry.position(ofSegment: index),
				associatedData: [], ciphertext: sealed))
	}
}
