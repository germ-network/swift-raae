import Testing

/// The aligned layout's arithmetic (seal-concrete-01 §4.2, §4.5).
@Suite("SEAL-attachment geometry")
struct SEALAttachmentGeometryTests {
	/// At lengths around every boundary the geometry is the one an exhaustive search over
	/// segment counts finds, and where the search finds none, it is the padded form.
	@Test(.disabled("pending")) func matchesAnExhaustiveSearch() throws {}

	/// The row's own parameters on both sides of each edge of the first padded window,
	/// 89,129,009 to 89,259,984. Within it, 89,194,497 is where the count becomes 1,362,
	/// whose header ends exactly on a slot boundary and needs no padding.
	@Test(.disabled("pending")) func firstPaddedWindowHasTheKnownEdges() throws {}

	/// A header that ends exactly on a slot boundary leaves no leading slot: no object has an
	/// empty first segment ahead of others.
	@Test(.disabled("pending")) func headerEndingOnABoundaryLeavesNoEmptySegment()
		throws
	{}

	/// Plaintext and ciphertext ranges tile their spaces in order, have equal lengths, and
	/// are `nil` past the last segment.
	@Test(.disabled("pending")) func rangesTileThePlaintextAndTheObject() throws {}

	/// Every segment after the first starts at a multiple of `segment_max`.
	@Test(.disabled("pending")) func segmentsAreAligned() throws {}

	@Test(.disabled("pending")) func emptyPlaintextIsOneEmptySegment() throws {}

	/// Negative and near-`Int.max` lengths throw rather than trap.
	@Test(.disabled("pending")) func unrepresentableLengthsAreRejected() throws {}
}
