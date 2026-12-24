import Crypto
import Foundation
import RAAE
import TestSupport
import Testing

@testable import SEAL

/// Sealing and per-segment opening under `SEAL-attachment` (seal-concrete-01 §7).
@Suite("SEAL-attachment")
struct SEALAttachmentTests {
	let cek = SymmetricKey(data: [UInt8](repeating: 0xAA, count: 32))

	/// Octet `i` is `i mod 251`, so equal ranges of different segments differ.
	func content(byteCount: Int) -> Data {
		Data((0..<byteCount).map { UInt8($0 % 251) })
	}

	/// Parameters under which a few segments make several epochs and slots.
	func small(aeadID: UInt16 = 0x0002, kdfID: UInt16 = 0x0001) throws -> SEALAttachment {
		try SEALAttachment(aeadID: aeadID, kdfID: kdfID, segmentMax: 4096, epochLength: 1)
	}

	/// Five segments in three epochs.
	func sample(_ scheme: SEALAttachment) throws -> (sealed: SealedAttachment, plaintext: Data)
	{
		let plaintext = content(byteCount: 17000)
		return (try scheme.seal(plaintext, cek: cek), plaintext)
	}

	func header(of sealed: SealedAttachment, _ scheme: SEALAttachment, _ byteCount: Int) throws
		-> Data
	{
		sealed.object.prefix(
			try scheme.geometry(plaintextByteCount: byteCount).headerByteCount)
	}

	func open(_ sealed: SealedAttachment, _ scheme: SEALAttachment, _ byteCount: Int) throws
		-> SEALAttachmentReader
	{
		try scheme.startDecryption(
			cek: cek, trustedReference: sealed.reference, plaintextByteCount: byteCount,
			header: try header(of: sealed, scheme, byteCount))
	}

	/// What `object` holds where the reader expects a segment, cut off at its end.
	func ciphertext(_ index: UInt64, of object: Data, _ reader: SEALAttachmentReader) -> Data {
		let range = reader.geometry.ciphertextRange(ofSegment: index)!
		return Data(object[range.clamped(to: 0..<object.count)])
	}

	// MARK: Known answers, from the independent computation in `Spec/tools`

	/// Header byte for byte and the whole object by digest: the row's parameters with two
	/// segments, one and an empty one, several epochs, and a padded leading slot.
	@Test func objectsMatchTheIndependentComputation() throws {
		let vectors = try Vectors.load("Attachment")
		let cek = SymmetricKey(data: Hex.decode(vectors["cek_hex"] as! String))
		let salt = Hex.decode(vectors["salt_hex"] as! String)
		let cases = vectors["cases"] as! [[String: Any]]
		#expect(cases.count == 5)
		for v in cases {
			let name = v["name"] as! String
			let scheme = try SEALAttachment(
				aeadID: UInt16(vectors["aead_id"] as! Int),
				kdfID: UInt16(vectors["kdf_id"] as! Int),
				segmentMax: UInt32(v["segment_max"] as! Int),
				epochLength: UInt8(v["epoch_length"] as! Int))
			let plaintext = content(byteCount: v["plaintext_byte_count"] as! Int)
			let header = v["header_hex"] as! String
			let sealed = try scheme.seal(
				plaintext, cek: cek,
				globalAssociatedData: Data(
					Hex.decode(v["global_associated_data_hex"] as! String)),
				salt: salt)
			#expect(
				Hex.encode(Array(sealed.object.prefix(header.count / 2))) == header,
				"\(name)")
			#expect(sealed.object.count == v["object_byte_count"] as? Int, "\(name)")
			#expect(
				Hex.encode(Array(SHA256.hash(data: sealed.object)))
					== v["object_sha256_hex"] as? String, "\(name)")

			let geometry = try scheme.geometry(plaintextByteCount: plaintext.count)
			#expect(
				geometry.segmentCount == UInt64(v["segment_count"] as! Int),
				"\(name)")
			#expect(geometry.headerByteCount == header.count / 2, "\(name)")
			#expect(
				geometry.ciphertextOffset - geometry.headerByteCount
					== v["padding_byte_count"] as? Int, "\(name)")
		}
		// The row's own parameters are what the public initializer selects.
		let row = try SEALAttachment(aeadID: 0x0002, kdfID: 0x0001)
		#expect(row.segmentMax == cases[0]["segment_max"] as! Int)
		#expect(row.epochLength == cases[0]["epoch_length"] as! Int)
	}

	/// The reference is the object's first `32 + 2 * Nh` octets.
	@Test(arguments: [(UInt16(0x0001), 32), (0x0002, 48), (0x0003, 64)])
	func referenceIsReturnedApartFromTheObject(kdfID: UInt16, hashByteCount: Int) throws {
		let scheme = try SEALAttachment(aeadID: 0x0002, kdfID: kdfID)
		// A slice, whose indices do not start at zero.
		let plaintext = content(byteCount: 70_001).dropFirst()
		let sealed = try scheme.seal(plaintext, cek: cek)
		#expect(sealed.reference.count == 32 + 2 * hashByteCount)
		#expect(sealed.object.prefix(sealed.reference.count) == sealed.reference)
		#expect(
			sealed.object.count
				== (try scheme.geometry(plaintextByteCount: 70_000)).objectByteCount
		)
		// The slice's own octets are what is sealed.
		let salt = [UInt8](repeating: 0x04, count: 32)
		#expect(
			try scheme.seal(
				plaintext, cek: cek, globalAssociatedData: Data(), salt: salt)
				== scheme.seal(
					Data(Array(plaintext)), cek: cek,
					globalAssociatedData: Data(),
					salt: salt))
		// Each call draws its own salt.
		#expect(
			try scheme.seal(plaintext, cek: cek).reference.prefix(32)
				!= sealed.reference.prefix(32))
	}

	// MARK: Reading

	/// Every supported suite, at lengths of one, several and padded segments.
	@Test(
		arguments: [UInt16(0x0001), 0x0002, 0x001D, 0x001F],
		[UInt16(0x0001), 0x0002, 0x0003])
	func everySegmentRoundTrips(aeadID: UInt16, kdfID: UInt16) throws {
		let scheme = try small(aeadID: aeadID, kdfID: kdfID)
		let padded = try #require(
			try stride(from: 4096, to: 1 << 20, by: 1000).first {
				let geometry = try scheme.geometry(plaintextByteCount: $0)
				return geometry.ciphertextOffset > geometry.headerByteCount
			})
		for length in [0, 1, 3000, 17000, padded] {
			let plaintext = content(byteCount: length)
			let sealed = try scheme.seal(
				plaintext, cek: cek, globalAssociatedData: Data("context".utf8))
			let reader = try scheme.startDecryption(
				cek: cek, trustedReference: sealed.reference,
				plaintextByteCount: length,
				header: try header(of: sealed, scheme, length),
				globalAssociatedData: Data("context".utf8))
			#expect(
				reader.geometry == (try scheme.geometry(plaintextByteCount: length))
			)
			var opened = Data(count: length)
			for index in (0..<reader.geometry.segmentCount).reversed() {
				let range = try #require(
					reader.geometry.plaintextRange(ofSegment: index))
				opened.replaceSubrange(
					range,
					with: try reader.decrypt(
						ciphertext(index, of: sealed.object, reader),
						ofSegment: index))
			}
			#expect(opened == plaintext, "\(length)")
		}
	}

	/// One segment opens from the header and its own ciphertext, with the rest of the
	/// object absent.
	@Test func oneSegmentOpensWithoutTheOthers() throws {
		let scheme = try small()
		let (sealed, plaintext) = try sample(scheme)
		let geometry = try scheme.geometry(plaintextByteCount: plaintext.count)
		let range = try #require(geometry.ciphertextRange(ofSegment: 3))
		// Slices, whose indices do not start at zero.
		let received = Data([0]) + sealed.object.prefix(geometry.headerByteCount)
		let reader = try scheme.startDecryption(
			cek: cek, trustedReference: (Data([0]) + sealed.reference).dropFirst(),
			plaintextByteCount: plaintext.count, header: received.dropFirst())
		#expect(
			try reader.decrypt(sealed.object[range], ofSegment: 3)
				== plaintext[geometry.plaintextRange(ofSegment: 3)!])
	}

	// MARK: Rejection

	/// Other content sealed under the same key, salt and `G`, so with the same commitment:
	/// its header is refused, and so are its segments under the honest header.
	@Test func consistentResealUnderTheSameKeyIsRejected() throws {
		let scheme = try small()
		let salt = [UInt8](repeating: 0x04, count: 32)
		let honest = try scheme.seal(
			content(byteCount: 17000), cek: cek, globalAssociatedData: Data(),
			salt: salt)
		let other = try scheme.seal(
			Data(content(byteCount: 17000).reversed()), cek: cek,
			globalAssociatedData: Data(), salt: salt)
		#expect(honest.reference.prefix(64) == other.reference.prefix(64))
		#expect(honest.reference != other.reference)

		let otherHeader = try header(of: other, scheme, 17000)
		#expect(throws: SEALError.snapshotMismatch) {
			_ = try scheme.startDecryption(
				cek: cek, trustedReference: honest.reference,
				plaintextByteCount: 17000, header: otherHeader)
		}
		// With the honest reference copied to its front, this header is consistent in
		// itself: heads match entries. Only the trusted snapshot tells it apart.
		let spliced = honest.reference + otherHeader.dropFirst(honest.reference.count)
		#expect(throws: SEALError.snapshotMismatch, "only the snapshot catches this") {
			_ = try scheme.startDecryption(
				cek: cek, trustedReference: honest.reference,
				plaintextByteCount: 17000, header: spliced)
		}
		let reader = try open(honest, scheme, 17000)
		for index in 0..<reader.geometry.segmentCount {
			#expect(throws: SEALError.segmentNotInVerifiedSet(index)) {
				_ = try reader.decrypt(
					ciphertext(index, of: other.object, reader),
					ofSegment: index)
			}
		}
	}

	@Test func alteredCiphertextIsRejectedByIndex() throws {
		let scheme = try small()
		let (sealed, plaintext) = try sample(scheme)
		let reader = try open(sealed, scheme, plaintext.count)
		for index in 0..<reader.geometry.segmentCount {
			let honest = ciphertext(index, of: sealed.object, reader)
			var flipped = honest
			flipped[flipped.endIndex - 1] ^= 1
			for altered in [flipped, honest.dropLast(), honest + [0], Data()] {
				#expect(throws: SEALError.segmentNotInVerifiedSet(index)) {
					_ = try reader.decrypt(altered, ofSegment: index)
				}
			}
			_ = try reader.decrypt(honest, ofSegment: index)
		}
	}

	/// Any one octet of the header: the copy of the reference, a head, a digest or a tag.
	@Test func alteredHeaderIsRejected() throws {
		let scheme = try small()
		let (sealed, plaintext) = try sample(scheme)
		let honest = try header(of: sealed, scheme, plaintext.count)
		for offset in honest.indices {
			var altered = honest
			altered[offset] ^= 1
			#expect(throws: SEALError.snapshotMismatch, "\(offset)") {
				_ = try scheme.startDecryption(
					cek: cek, trustedReference: sealed.reference,
					plaintextByteCount: plaintext.count, header: altered)
			}
		}
	}

	/// A segment presented at another index.
	@Test func movedSegmentIsRejected() throws {
		let scheme = try small()
		let (sealed, plaintext) = try sample(scheme)
		let reader = try open(sealed, scheme, plaintext.count)
		// Segments 1 to 3 are full, so their lengths do not give the move away.
		let moved = ciphertext(1, of: sealed.object, reader)
		#expect(moved.count == ciphertext(2, of: sealed.object, reader).count)
		#expect(throws: SEALError.segmentNotInVerifiedSet(2)) {
			_ = try reader.decrypt(moved, ofSegment: 2)
		}
	}

	/// A plaintext length that gives another count fails at the header. One that gives the
	/// same count fails at the last segment, or at the first where it moves the first
	/// segment out of the leading slot.
	@Test func wrongPlaintextLengthIsRejected() throws {
		let scheme = try small()
		let (sealed, plaintext) = try sample(scheme)
		let expected = try scheme.geometry(plaintextByteCount: plaintext.count)
		let longer = try scheme.geometry(plaintextByteCount: plaintext.count + 4096)
		#expect(longer.segmentCount == expected.segmentCount + 1)
		#expect(
			throws: SEALError.headerByteCountMismatch(
				expected: longer.headerByteCount, got: expected.headerByteCount)
		) {
			_ = try scheme.startDecryption(
				cek: cek, trustedReference: sealed.reference,
				plaintextByteCount: plaintext.count + 4096,
				header: sealed.object.prefix(expected.headerByteCount))
		}
		#expect(throws: SEALError.snapshotMismatch) {
			_ = try scheme.startDecryption(
				cek: cek, trustedReference: sealed.reference,
				plaintextByteCount: plaintext.count + 4096,
				header: sealed.object.prefix(longer.headerByteCount))
		}

		for wrong in [plaintext.count - 1, plaintext.count + 1] {
			let reader = try open(sealed, scheme, wrong)
			#expect(reader.geometry.segmentCount == expected.segmentCount)
			_ = try reader.decrypt(
				ciphertext(0, of: sealed.object, reader), ofSegment: 0)
			let last = expected.segmentCount - 1
			#expect(throws: SEALError.segmentNotInVerifiedSet(last)) {
				_ = try reader.decrypt(
					ciphertext(last, of: sealed.object, reader), ofSegment: last
				)
			}
		}

		// 249,888 octets fill the leading slot; one more pads it, at the same count.
		let filled = try scheme.seal(content(byteCount: 249_888), cek: cek)
		let reader = try open(filled, scheme, 249_889)
		#expect(
			reader.geometry.segmentCount
				== (try scheme.geometry(plaintextByteCount: 249_888)).segmentCount)
		#expect(throws: SEALError.segmentNotInVerifiedSet(0)) {
			_ = try reader.decrypt(
				ciphertext(0, of: filled.object, reader), ofSegment: 0)
		}
	}

	/// A segment the reference authenticates but that was not sealed under this key: a key
	/// holder's reference over garbage.
	@Test func authenticatedGarbageFailsDecryption() throws {
		let scheme = try small()
		let salt = [UInt8](repeating: 0x04, count: 32)
		let schedule = try PayloadSchedule(
			protocolID: ProtocolID.immutable, cek: cek,
			payloadInfo: PayloadInfo(
				aeadID: 0x0002, segmentMax: 4096, kdfID: 0x0001,
				snapID: SnapID.epochDigestTree, nonceMode: .derived, epochLength: 1,
				salt: salt))
		let tree = EpochDigestTree(schedule: schedule)
		let garbage = content(byteCount: 100)
		let digest = schedule.kdf.longHash(Array(garbage))
		let tag = [UInt8](repeating: 7, count: 16)
		let heads = tree.heads(leaves: [
			tree.leaf(
				at: SegmentPosition(index: 0, isFinal: true),
				ciphertextDigest: digest,
				tag: tag)
		])
		let reference = Data(
			salt + schedule.commitment
				+ tree.keyedSnapshot(segmentCount: 1, heads: heads))
		let reader = try scheme.startDecryption(
			cek: cek, trustedReference: reference, plaintextByteCount: 100,
			header: reference + heads[0] + digest + tag)
		#expect(throws: AEADError.authenticationFailure) {
			_ = try reader.decrypt(garbage, ofSegment: 0)
		}
	}

	/// Pins the error. The snapshot binds the commitment too, so it would also refuse these.
	@Test func wrongKeyOrAssociatedDataFailsTheCommitment() throws {
		let scheme = try small()
		let sealed = try scheme.seal(
			content(byteCount: 100), cek: cek, globalAssociatedData: Data([1]))
		let header = try header(of: sealed, scheme, 100)
		func start(_ scheme: SEALAttachment, _ cek: SymmetricKey, _ context: Data) throws {
			_ = try scheme.startDecryption(
				cek: cek, trustedReference: sealed.reference,
				plaintextByteCount: 100,
				header: header, globalAssociatedData: context)
		}
		try start(scheme, cek, Data([1]))
		let otherKey = SymmetricKey(data: [UInt8](repeating: 0xAB, count: 32))
		for attempt in [
			{ try start(scheme, otherKey, Data([1])) },
			{ try start(scheme, cek, Data([2])) },
			{ try start(scheme, cek, Data()) },
			{ try start(small(aeadID: 0x001D), cek, Data([1])) },
		] {
			#expect(throws: PayloadSchedule.CommitmentError.commitmentMismatch) {
				try attempt()
			}
		}
	}

	@Test func wrongSizedInputsAreRejected() throws {
		let scheme = try small()
		let (sealed, plaintext) = try sample(scheme)
		let honest = try header(of: sealed, scheme, plaintext.count)
		for reference in [Data(), sealed.reference.dropLast(), sealed.reference + [0]] {
			#expect(
				throws: SEALError.referenceByteCountMismatch(
					expected: 96, got: reference.count)
			) {
				_ = try scheme.startDecryption(
					cek: cek, trustedReference: reference,
					plaintextByteCount: plaintext.count, header: honest)
			}
		}
		for header in [Data(), honest.dropLast(), honest + [0]] {
			#expect(
				throws: SEALError.headerByteCountMismatch(
					expected: honest.count, got: header.count)
			) {
				_ = try scheme.startDecryption(
					cek: cek, trustedReference: sealed.reference,
					plaintextByteCount: plaintext.count, header: header)
			}
		}
		#expect(throws: SEALError.unsupportedPlaintextByteCount(-1)) {
			_ = try scheme.startDecryption(
				cek: cek, trustedReference: sealed.reference,
				plaintextByteCount: -1,
				header: honest)
		}
	}

	/// An index past the last segment.
	@Test func unknownSegmentIsRejected() throws {
		let scheme = try small()
		let (sealed, plaintext) = try sample(scheme)
		let reader = try open(sealed, scheme, plaintext.count)
		let last = reader.geometry.segmentCount - 1
		for index in [last + 1, last + 2, .max] {
			for bytes in [Data(), ciphertext(last, of: sealed.object, reader)] {
				#expect(throws: SEALError.segmentNotInVerifiedSet(index)) {
					_ = try reader.decrypt(bytes, ofSegment: index)
				}
			}
		}
	}
}
