import Crypto
import TestSupport
import Testing

@testable import RAAE

/// The epoch digest tree against seal-concrete-01 Appendix D.21, and the schedule rules
/// around `snap_id` 0x0003.
@Suite("epoch digest tree")
struct EpochDigestTreeTests {
	let vector: [String: Any]
	let schedule: PayloadSchedule
	let tree: EpochDigestTree
	let leaves: [[UInt8]]

	init() throws {
		vector = try Vectors.load("D21")
		schedule = try Vectors.schedule(from: vector)
		tree = EpochDigestTree(schedule: schedule)
		leaves = (vector["leaves_hex"] as! [String]).map(Hex.decode)
	}

	/// Commitment and snap_key of the D.21 context, whose `payload_info` carries
	/// `segment_commitment` 0x01.
	@Test func scheduleMatchesD21() {
		let expected = vector["schedule"] as! [String: Any]
		#expect(Hex.encode(schedule.commitment) == expected["commitment_hex"] as? String)
		#expect(keyHex(schedule.snapKey) == expected["snap_key_hex"] as? String)
		#expect(schedule.payloadInfo.kdfInfoElements[4] == [0x01])
	}

	/// Leaves, both epoch heads and the keyed snapshot, byte for byte.
	@Test func leavesHeadsAndSnapshotMatchD21() {
		let ciphertexts = (vector["ciphertexts_hex"] as! [String]).map(Hex.decode)
		for (index, leaf) in leaves.enumerated() {
			let position = SegmentPosition(index: UInt64(index), isFinal: index == 3)
			// The appendix prints only the first two ciphertexts.
			let digest =
				index < ciphertexts.count
				? schedule.kdf.longHash(ciphertexts[index]) : Array(leaf[..<32])
			#expect(
				tree.leaf(
					at: position, ciphertextDigest: digest,
					tag: Array(leaf[32..<48])) == leaf)
		}

		let heads = tree.heads(leaves: leaves)
		#expect(heads.map(Hex.encode) == vector["epoch_heads_hex"] as? [String])
		#expect(
			Hex.encode(tree.keyedSnapshot(segmentCount: 4, heads: heads))
				== vector["snapshot_hex"] as? String)
	}

	/// D.21's `snapshot(2)`, over the first epoch alone, and the same heads at another
	/// count giving another snapshot.
	@Test func snapshotBindsTheCount() {
		#expect(
			Hex.encode(
				tree.keyedSnapshot(
					segmentCount: 2,
					heads: tree.heads(leaves: Array(leaves[..<2])))
			) == vector["snapshot_at_2_hex"] as? String)
		let heads = tree.heads(leaves: leaves)
		#expect(
			tree.keyedSnapshot(segmentCount: 3, heads: heads)
				!= tree.keyedSnapshot(segmentCount: 4, heads: heads))
	}

	/// A last epoch shorter than `2^r` gets its own head, with its own leaf count. Every
	/// value is `Nh` octets under every KDF.
	@Test(arguments: [UInt16(0x0001), 0x0002, 0x0003])
	func shortFinalEpochHasItsOwnHead(kdfID: UInt16) throws {
		func makeSchedule(epochLength: UInt8) throws -> PayloadSchedule {
			var info = Vectors.payloadInfo(from: vector)
			info.kdfID = kdfID
			info.epochLength = epochLength
			return try PayloadSchedule(
				protocolID: ProtocolID.immutable,
				cek: SymmetricKey(data: Hex.decode(vector["cek_hex"] as! String)),
				payloadInfo: info)
		}
		/// seal-concrete-01 §5.2 and Table 8, written out.
		func value(
			_ schedule: PayloadSchedule, _ label: String, _ count: UInt8, _ run: [UInt8]
		)
			-> [UInt8]
		{
			schedule.kdf.derive(
				protocolID: Array("SEAL-RO-v1".utf8), label: Array(label.utf8),
				ikm: schedule.snapKey,
				info: schedule.payloadInfo.kdfInfoElements + [
					schedule.commitment, [0, 0, 0, 0, 0, 0, 0, count],
					schedule.kdf.longHash(run),
				],
				outputLength: [1: 32, 2: 48, 3: 64][kdfID]!)
		}
		let framed = leaves.map { [0x00, 56] + $0 }

		let schedule = try makeSchedule(epochLength: 1)
		let tree = EpochDigestTree(schedule: schedule)
		let heads = tree.heads(leaves: Array(leaves[..<3]))
		#expect(
			heads == [
				value(schedule, "snap_epoch", 2, framed[0] + framed[1]),
				value(schedule, "snap_epoch", 1, framed[2]),
			])
		#expect(
			tree.keyedSnapshot(segmentCount: 3, heads: heads)
				== value(schedule, "snap_epoch_root", 3, Array(heads.joined())))

		// The largest epoch_length holds every leaf in one epoch.
		let single = try makeSchedule(epochLength: 63)
		#expect(
			EpochDigestTree(schedule: single).heads(leaves: leaves)
				== [value(single, "snap_epoch", 4, Array(framed.joined()))])
	}

	/// `SEAL-RO-v1` admits 0x0003. `SEAL-RW-v1` and unknown protocol IDs are refused with
	/// `invalidProfileTuple`: the tree here covers derived nonces and write-once objects.
	@Test(arguments: [PayloadInfo.NonceMode.random, .derived])
	func onlyTheWriteOnceProfileAdmitsTheTree(nonceMode: PayloadInfo.NonceMode) throws {
		func makeSchedule(_ protocolID: [UInt8]) throws {
			_ = try PayloadSchedule(
				protocolID: protocolID,
				cek: SymmetricKey(data: [UInt8](repeating: 0xAA, count: 32)),
				// An MRAE AEAD, so that the derived mode itself is not the objection.
				payloadInfo: PayloadInfo(
					aeadID: 0x001F, segmentMax: 65536, kdfID: 0x0001,
					snapID: SnapID.epochDigestTree, nonceMode: nonceMode,
					epochLength: 10, salt: [UInt8](repeating: 0x04, count: 32)))
		}
		let refusal = PayloadSchedule.ScheduleError.invalidProfileTuple(
			nonceMode: nonceMode, snapID: SnapID.epochDigestTree)
		if nonceMode == .derived {
			try makeSchedule(ProtocolID.immutable)
		} else {
			#expect(throws: refusal) { try makeSchedule(ProtocolID.immutable) }
		}
		#expect(throws: refusal) { try makeSchedule(ProtocolID.mutable) }
		#expect(throws: refusal) { try makeSchedule(Array("CUSTOM-v1".utf8)) }
	}
}
