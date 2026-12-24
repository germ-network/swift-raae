import Foundation
import RAAE
import Testing

@testable import SEAL

/// The aligned layout's arithmetic (seal-concrete-01 §4.2, §4.5).
@Suite("SEAL-attachment geometry")
struct SEALAttachmentGeometryTests {
	struct Parameters: Sendable {
		var kdfID: UInt16
		var segmentMax: Int
		var epochLength: UInt8

		var scheme: SEALAttachment {
			get throws {
				try SEALAttachment(
					aeadID: 0x0002, kdfID: kdfID,
					segmentMax: UInt32(segmentMax), epochLength: epochLength)
			}
		}

		/// seal-concrete-01 §4.5: `32 + commitment_length + Nh + n_ep * Nh + (Nh + Nt) * n_seg`.
		func headerByteCount(_ count: Int) -> Int {
			let nh = [0x0001: 32, 0x0002: 48, 0x0003: 64][Int(kdfID)]!
			var epochs = 0
			for index in 0..<count
			where index == 0 || index >> epochLength != (index - 1) >> epochLength {
				epochs += 1
			}
			return 32 + nh + nh + epochs * nh + (nh + 16) * count
		}

		/// From the header's end to the next slot boundary.
		func slot(_ count: Int) -> Int {
			let header = headerByteCount(count)
			return Set(stride(from: 0, through: header + segmentMax, by: segmentMax))
				.filter { $0 >= header }.min()! - header
		}

		/// Lengths on both sides of every edge at which up to `count` segments can change
		/// the layout.
		func edges(upTo count: Int) -> [Int] {
			var lengths: Set<Int> = []
			for n in 1...count {
				// Full segments alone, then the least and the most that `n` segments
				// hold with the first in the slot.
				let full = (n - 1) * segmentMax
				let most = slot(n) + full
				for edge in [full, most - segmentMax, most] {
					lengths.formUnion([edge - 1, edge, edge + 1])
				}
			}
			return lengths.filter { $0 >= 0 }.sorted()
		}
	}

	static let small = [
		Parameters(kdfID: 0x0001, segmentMax: 4096, epochLength: 1),
		Parameters(kdfID: 0x0002, segmentMax: 4096, epochLength: 0),
		Parameters(kdfID: 0x0003, segmentMax: 4096, epochLength: 3),
		Parameters(kdfID: 0x0001, segmentMax: 4096, epochLength: 63),
	]

	/// At lengths around every boundary the geometry is the one an exhaustive search over
	/// segment counts finds, and where the search finds none, it is the padded form.
	@Test(arguments: small) func matchesAnExhaustiveSearch(parameters: Parameters) throws {
		let scheme = try parameters.scheme
		let segmentMax = parameters.segmentMax
		let slots = (0...140).map { $0 == 0 ? 0 : parameters.slot($0) }
		var padded = 0
		for length in parameters.edges(upTo: 130) {
			// The segment lengths of the filled form with `count` segments, if it exists
			// and leaves none empty.
			func filled(_ count: Int) -> [Int]? {
				if count == 1 { return length <= slots[1] ? [length] : nil }
				let last = length - slots[count] - (count - 2) * segmentMax
				guard slots[count] > 0, (1...segmentMax).contains(last) else {
					return nil
				}
				return [slots[count]]
					+ Array(repeating: segmentMax, count: count - 2) + [last]
			}
			let geometry = try scheme.geometry(plaintextByteCount: length)
			let expected: [Int]
			let padding: Int
			if let segments = (1...140).lazy.compactMap(filled).first {
				(expected, padding) = (segments, 0)
			} else {
				padded += 1
				let count = Int((Double(length) / Double(segmentMax)).rounded(.up))
				expected =
					Array(repeating: segmentMax, count: count - 1)
					+ [length - (count - 1) * segmentMax]
				padding = slots[count]
			}
			let header = parameters.headerByteCount(expected.count)
			#expect(geometry.segmentCount == UInt64(expected.count), "\(length)")
			#expect(geometry.headerByteCount == header, "\(length)")
			#expect(geometry.objectByteCount == header + padding + length, "\(length)")
			#expect(
				(0..<geometry.segmentCount).map {
					geometry.ciphertextRange(ofSegment: $0)?.count
				} == expected, "\(length)")
			#expect(
				geometry.ciphertextRange(ofSegment: 0)?.lowerBound == header
					+ padding,
				"\(length)")
		}
		#expect(padded > 0)
	}

	/// The row's own parameters on both sides of each edge of the first padded window,
	/// 89,129,009 to 89,259,984. Within it, 89,194,497 is where the count becomes 1,362,
	/// whose header ends exactly on a slot boundary and needs no padding.
	@Test func firstPaddedWindowHasTheKnownEdges() throws {
		let scheme = try SEALAttachment(aeadID: 0x0002, kdfID: 0x0001)
		for (length, count, header, first) in [
			(89_129_008, 1361, 65488, 65488..<65536),
			(89_129_009, 1361, 65488, 65536..<131_072),
			(89_194_496, 1361, 65488, 65536..<131_072),
			(89_194_497, 1362, 65536, 65536..<131_072),
			(89_259_984, 1362, 65536, 65536..<131_072),
			(89_259_985, 1363, 65584, 65584..<131_072),
		] {
			let geometry = try scheme.geometry(plaintextByteCount: length)
			#expect(geometry.segmentCount == UInt64(count), "\(length)")
			#expect(geometry.headerByteCount == header, "\(length)")
			#expect(geometry.ciphertextRange(ofSegment: 0) == first, "\(length)")
			#expect(geometry.objectByteCount == first.lowerBound + length, "\(length)")
		}
	}

	/// A header that ends exactly on a slot boundary leaves no leading slot: no object has an
	/// empty first segment ahead of others.
	@Test func headerEndingOnABoundaryLeavesNoEmptySegment() throws {
		// One epoch and 168 segments: 32 + 3 * 32 + 48 * 168 = 2 * 4096.
		let parameters = Parameters(kdfID: 0x0001, segmentMax: 4096, epochLength: 63)
		let scheme = try parameters.scheme
		#expect(parameters.headerByteCount(168) == 8192)
		let geometry = try scheme.geometry(plaintextByteCount: 167 * 4096 + 1)
		#expect(geometry.segmentCount == 168)
		#expect(geometry.headerByteCount == 8192)
		#expect(geometry.ciphertextRange(ofSegment: 0) == 8192..<12288)
		for length in parameters.edges(upTo: 170) where length > 0 {
			let geometry = try scheme.geometry(plaintextByteCount: length)
			for index in 0..<geometry.segmentCount {
				#expect(
					geometry.plaintextRange(ofSegment: index)?.isEmpty == false,
					"\(length) \(index)")
			}
		}
	}

	/// Plaintext and ciphertext ranges tile their spaces in order, have equal lengths, and
	/// are `nil` past the last segment.
	@Test(arguments: small) func rangesTileThePlaintextAndTheObject(parameters: Parameters)
		throws
	{
		let scheme = try parameters.scheme
		for length in parameters.edges(upTo: 90) {
			let geometry = try scheme.geometry(plaintextByteCount: length)
			var plaintextEnd = 0
			var objectEnd = geometry.ciphertextOffset
			for index in 0..<geometry.segmentCount {
				let plaintext = try #require(
					geometry.plaintextRange(ofSegment: index))
				let ciphertext = try #require(
					geometry.ciphertextRange(ofSegment: index))
				#expect(plaintext.lowerBound == plaintextEnd)
				#expect(ciphertext.lowerBound == objectEnd)
				#expect(plaintext.count == ciphertext.count)
				plaintextEnd = plaintext.upperBound
				objectEnd = ciphertext.upperBound
			}
			#expect(plaintextEnd == length)
			#expect(objectEnd == geometry.objectByteCount)
			for index in [geometry.segmentCount, geometry.segmentCount + 1, .max] {
				#expect(geometry.plaintextRange(ofSegment: index) == nil)
				#expect(geometry.ciphertextRange(ofSegment: index) == nil)
			}
		}
	}

	/// Every segment after the first starts at a multiple of `segment_max`.
	@Test(arguments: small + [Parameters(kdfID: 0x0001, segmentMax: 65536, epochLength: 10)])
	func segmentsAreAligned(parameters: Parameters) throws {
		let scheme = try parameters.scheme
		for length in parameters.edges(upTo: 90) {
			let geometry = try scheme.geometry(plaintextByteCount: length)
			for index in 1..<max(1, geometry.segmentCount) {
				let start = geometry.ciphertextRange(ofSegment: index)?.lowerBound
				#expect(start.map { $0 % parameters.segmentMax } == 0)
			}
		}
	}

	@Test func emptyPlaintextIsOneEmptySegment() throws {
		let geometry = try SEALAttachment(aeadID: 0x0002, kdfID: 0x0001)
			.geometry(plaintextByteCount: 0)
		#expect(geometry.segmentCount == 1)
		#expect(geometry.headerByteCount == 32 + 3 * 32 + 48)
		#expect(geometry.objectByteCount == geometry.headerByteCount)
		#expect(geometry.plaintextRange(ofSegment: 0) == 0..<0)
		#expect(geometry.ciphertextRange(ofSegment: 0) == 176..<176)
		#expect(geometry.plaintextRange(ofSegment: 1) == nil)
	}

	/// Negative and near-`Int.max` lengths throw rather than trap.
	@Test func unrepresentableLengthsAreRejected() throws {
		for kdfID in [UInt16(0x0001), 0x0003] {
			// The smallest segments and epochs give the largest header.
			let scheme = try SEALAttachment(
				aeadID: 0x0002, kdfID: kdfID, segmentMax: 4096, epochLength: 0)
			for length in [-1, .min, Int.max / 2 + 1, .max] {
				#expect(throws: SEALError.unsupportedPlaintextByteCount(length)) {
					_ = try scheme.geometry(plaintextByteCount: length)
				}
			}
			let largest = try scheme.geometry(plaintextByteCount: Int.max / 2)
			let last = try #require(
				largest.ciphertextRange(ofSegment: largest.segmentCount - 1))
			#expect(last.upperBound == largest.objectByteCount)
		}
	}
}
