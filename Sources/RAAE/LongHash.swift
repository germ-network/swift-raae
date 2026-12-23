import Crypto
import Foundation

/// The raAE hash `LH` (raae-04 §4.3), computed incrementally.
///
/// Equals ``KeyDerivation/longHash(_:)`` over the concatenation of the updates. A
/// consuming protocol can use it to digest content too large to hold in memory.
public struct LongHash {
	/// Creates an empty hash for a KDF.
	///
	/// - Throws: ``PayloadSchedule/ScheduleError/unsupportedKDF(_:)``.
	public init(kdfID: UInt16) throws {
		fatalError("unimplemented")
	}

	/// Appends `data` to the hashed octets.
	public mutating func update(data: some DataProtocol) {
		fatalError("unimplemented")
	}

	/// Returns the `Nh`-octet digest of everything appended so far.
	///
	/// The hash stays usable, so this also gives the digest of a prefix.
	public func finalize() -> [UInt8] {
		fatalError("unimplemented")
	}
}
