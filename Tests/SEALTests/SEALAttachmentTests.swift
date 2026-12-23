import Testing

/// Sealing and per-segment opening under `SEAL-attachment` (seal-concrete-01 §7).
@Suite("SEAL-attachment")
struct SEALAttachmentTests {
	// MARK: Known answers, from the independent computation in `Spec/tools`

	/// Header byte for byte and the whole object by digest: the row's parameters, several
	/// epochs, and a padded leading slot.
	@Test(.disabled("pending")) func objectsMatchTheIndependentComputation() throws {}

	/// The reference is the object's first `32 + 2 * Nh` octets.
	@Test(.disabled("pending")) func referenceIsReturnedApartFromTheObject() throws {}

	// MARK: Reading

	/// Every supported suite, at lengths of one, several and padded segments.
	@Test(.disabled("pending")) func everySegmentRoundTrips() throws {}

	/// One segment opens from the header and its own ciphertext, with the rest of the
	/// object absent.
	@Test(.disabled("pending")) func oneSegmentOpensWithoutTheOthers() throws {}

	// MARK: Rejection

	/// Other content sealed under the same key, salt and `G`, so with the same commitment:
	/// its header is refused, and so are its segments under the honest header.
	@Test(.disabled("pending")) func consistentResealUnderTheSameKeyIsRejected() throws {}

	@Test(.disabled("pending")) func alteredCiphertextIsRejectedByIndex() throws {}

	/// Any one octet of the header: the copy of the reference, a head, a digest or a tag.
	@Test(.disabled("pending")) func alteredHeaderIsRejected() throws {}

	/// A segment presented at another index.
	@Test(.disabled("pending")) func movedSegmentIsRejected() throws {}

	/// A plaintext length that gives another count fails at the header, and one that
	/// gives the same count fails at the last segment.
	@Test(.disabled("pending")) func wrongPlaintextLengthIsRejected() throws {}

	/// A segment the reference authenticates but that was not sealed under this key: a key
	/// holder's reference over garbage.
	@Test(.disabled("pending")) func authenticatedGarbageFailsDecryption() throws {}

	@Test(.disabled("pending")) func wrongKeyOrAssociatedDataFailsTheCommitment() throws {}

	@Test(.disabled("pending")) func wrongSizedInputsAreRejected() throws {}

	/// An index past the last segment.
	@Test(.disabled("pending")) func unknownSegmentIsRejected() throws {}
}
