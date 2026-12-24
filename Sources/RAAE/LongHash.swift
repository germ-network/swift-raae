import Crypto
import Foundation

/// The raAE hash `LH` (raae-04 §4.3), computed incrementally.
///
/// Equals ``KeyDerivation/longHash(_:)`` over the concatenation of the updates. A
/// consuming protocol can use it to digest content too large to hold in memory.
public struct LongHash: Sendable {
	/// `LH(x) = Extract("raAE-LP-v1", x)`, and Extract is HMAC with the salt as its key
	/// (RFC 5869 §2.2).
	private enum State: Sendable {
		case sha256(HMAC<SHA256>)
		case sha384(HMAC<SHA384>)
		case sha512(HMAC<SHA512>)
	}
	private var state: State

	/// Creates an empty hash for a KDF.
	///
	/// - Throws: ``PayloadSchedule/ScheduleError/unsupportedKDF(_:)``.
	public init(kdfID: UInt16) throws {
		let key = SymmetricKey(data: longHashLabel)
		switch kdfID {
		case 0x0001: state = .sha256(HMAC(key: key))
		case 0x0002: state = .sha384(HMAC(key: key))
		case 0x0003: state = .sha512(HMAC(key: key))
		default: throw PayloadSchedule.ScheduleError.unsupportedKDF(kdfID)
		}
	}

	/// Appends `data` to the hashed octets.
	public mutating func update(data: some DataProtocol) {
		switch state {
		case .sha256(var hmac):
			hmac.update(data: data)
			state = .sha256(hmac)
		case .sha384(var hmac):
			hmac.update(data: data)
			state = .sha384(hmac)
		case .sha512(var hmac):
			hmac.update(data: data)
			state = .sha512(hmac)
		}
	}

	/// Returns the `Nh`-octet digest of everything appended so far.
	///
	/// The hash stays usable, so this also gives the digest of a prefix.
	public func finalize() -> [UInt8] {
		switch state {
		case .sha256(let hmac): Array(hmac.finalize())
		case .sha384(let hmac): Array(hmac.finalize())
		case .sha512(let hmac): Array(hmac.finalize())
		}
	}
}
