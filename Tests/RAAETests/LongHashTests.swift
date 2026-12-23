import Testing

/// The incremental `LH` (raae-04 §4.3).
@Suite("LongHash")
struct LongHashTests {
	/// Any split of the input gives `KeyDerivation.longHash` of the whole, under every KDF.
	@Test(.disabled("pending")) func anySplitEqualsTheOneShotHash() throws {}

	/// `LH(ct_0)` as printed in seal-concrete-01 Appendix D.21's `leaf(0)`.
	@Test(.disabled("pending")) func matchesThePublishedDigest() throws {}

	/// Finalizing gives the digest of the prefix and does not disturb later updates.
	@Test(.disabled("pending")) func finalizeGivesAPrefixDigestAndLeavesTheHashUsable()
		throws
	{}

	@Test(.disabled("pending")) func unknownKDFIsRejected() throws {}
}
