/// The byte map of a `SEAL-attachment` object in the aligned layout
/// (draft-sullivan-seal-concrete-01 §4.2, derived-nonce sizes of §4.5), fixed by the
/// plaintext's length.
///
/// ```
/// object = header || leading slot || ct_1 || ... || ct_{n-1}
/// header = salt || commitment || keyed snapshot || epoch heads || (LH(ct_i) || tag_i)...
/// ```
///
/// There is no prefix ahead of the header. The first segment fills the leading slot,
/// with the fewest segments such that none is empty; an empty plaintext is one empty
/// segment. For some lengths no segment count fits that form, because one more segment
/// moves the end of the header onto or past a slot boundary. Those objects zero-pad the
/// slot up to the next boundary instead (by nothing when the header ends on one), and every segment but the last is full.
public struct SEALAttachmentGeometry: Equatable, Sendable {
	/// `n_seg`, at least 1.
	public let segmentCount: UInt64
	/// The size of the whole object.
	public let objectByteCount: Int
	/// The size of the header, which starts the object and is needed before any segment
	/// can be opened.
	public let headerByteCount: Int

	/// Where the first ciphertext segment starts: past the header and any padding.
	let ciphertextOffset: Int
	/// The first segment's length.
	let firstSegmentByteCount: Int
	let segmentMax: Int

	/// The range of a segment's ciphertext within the object, or `nil` past the last segment.
	public func ciphertextRange(ofSegment index: UInt64) -> Range<Int>? {
		fatalError("unimplemented")
	}

	/// The range of a segment's content within the plaintext, or `nil` past the last
	/// segment.
	public func plaintextRange(ofSegment index: UInt64) -> Range<Int>? {
		fatalError("unimplemented")
	}
}
