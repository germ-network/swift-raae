import Crypto
import Foundation
import RAAE
import Testing

@testable import SEAL

/// A segment set is whole only if its indices are exactly 0..n_seg-1 with the final
/// one last; without a snapshot authenticator it also has at least one segment.
@Suite("SEAL segment-set shape")
struct SEALFinalityTests {
	private func config(_ profile: SEALProfile) throws -> SEALConfiguration {
		try SEALConfiguration(profile: profile, aeadID: 0x0002, kdfID: 0x0001)
	}

	/// `verifyFinality` rejects `{0, 2 final}` and any other gap.
	@Test func readerRejectsNonContiguousSet() throws {
		let reader = try SEALFinalityTests.readerFor(.readOnly)
		#expect(throws: SEALError.incompleteSegmentSet) {
			try reader.verifyFinality(positions: [
				SegmentPosition(index: 0, isFinal: false),
				SegmentPosition(index: 2, isFinal: true),
			])
		}
		#expect(throws: SEALError.incompleteSegmentSet) {
			try reader.verifyFinality(positions: [
				SegmentPosition(index: 1, isFinal: true)
			])
		}
		try reader.verifyFinality(positions: [
			SegmentPosition(index: 1, isFinal: true),
			SegmentPosition(index: 0, isFinal: false),
		])
	}

	/// Under `SEAL-RO-v1` an empty presented set is rejected.
	@Test func readerRejectsEmptySetWithoutSnapshot() throws {
		let reader = try SEALFinalityTests.readerFor(.readOnly)
		#expect(throws: SEALError.incompleteSegmentSet) {
			try reader.verifyFinality(positions: [])
		}
	}

	/// `finalize` rejects a written set with a gap below the final index.
	@Test(arguments: [SEALProfile.readOnly, .readWrite])
	func writerRejectsNonContiguousSet(profile: SEALProfile) throws {
		let writer = try config(profile).startEncryption(
			cek: SEALConfiguration.generateCEK())
		_ = try writer.encrypt([1], at: SegmentPosition(index: 0, isFinal: false))
		_ = try writer.encrypt([2], at: SegmentPosition(index: 2, isFinal: true))
		#expect(throws: SEALError.incompleteSegmentSet) { _ = try writer.finalize() }
	}

	/// `finalize` with no segments throws `emptyImmutableObject` under `SEAL-RO-v1`.
	@Test func writerRejectsEmptyReadOnlyObject() throws {
		let writer = try config(.readOnly).startEncryption(
			cek: SEALConfiguration.generateCEK())
		#expect(throws: SEALError.emptyImmutableObject) { _ = try writer.finalize() }
	}

	/// Under `SEAL-RW-v1` the empty object is valid: it finalizes, and its snapshot
	/// verifies over the empty set.
	@Test func emptyReadWriteObjectIsValid() throws {
		let rw = try config(.readWrite)
		let cek = SEALConfiguration.generateCEK()
		let object = try rw.startEncryption(cek: cek).finalize()
		#expect(object.segmentCount == 0)
		let reader = try rw.startDecryption(cek: cek, header: object.header)
		try reader.verifySnapshot(object.snapshot!.keyedSnapshot, segments: [])
	}

	private static func readerFor(_ profile: SEALProfile) throws -> SEALReader {
		let config = try SEALConfiguration(profile: profile, aeadID: 0x0002, kdfID: 0x0001)
		let cek = SEALConfiguration.generateCEK()
		return try config.startDecryption(
			cek: cek, header: try config.startEncryption(cek: cek).header)
	}
}
