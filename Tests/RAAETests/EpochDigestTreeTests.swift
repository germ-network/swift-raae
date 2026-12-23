import Testing

/// The epoch digest tree against seal-concrete-01 Appendix D.21, and the schedule rules
/// around `snap_id` 0x0003.
@Suite("epoch digest tree")
struct EpochDigestTreeTests {
	/// Commitment and snap_key of the D.21 context, whose `payload_info` carries
	/// `segment_commitment` 0x01.
	@Test(.disabled("pending")) func scheduleMatchesD21() throws {}

	/// Leaves, both epoch heads and the keyed snapshot, byte for byte.
	@Test(.disabled("pending")) func leavesHeadsAndSnapshotMatchD21() throws {}

	/// D.21's `snapshot(2)` over the first epoch alone: the same heads at another count
	/// give another snapshot.
	@Test(.disabled("pending")) func snapshotBindsTheCount() throws {}

	/// A last epoch shorter than `2^r` gets its own head, with its own leaf count.
	@Test(.disabled("pending")) func shortFinalEpochHasItsOwnHead() throws {}

	/// `SEAL-RO-v1` admits 0x0003. `SEAL-RW-v1` and unknown protocol IDs are refused with
	/// `invalidProfileTuple`: the tree here covers derived nonces and write-once objects.
	@Test(.disabled("pending")) func onlyTheWriteOnceProfileAdmitsTheTree() throws {}
}
