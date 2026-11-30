import Crypto
import Foundation
import SecretBytes

@testable import RAAE

/// Read the raw bytes of a `SymmetricKey` (test-only; production keeps keys opaque).
func keyBytes(_ key: SymmetricKey) -> [UInt8] { key.withUnsafeBytes { Array($0) } }

/// Hex of a `SymmetricKey`'s bytes.
func keyHex(_ key: SymmetricKey) -> String { Hex.encode(keyBytes(key)) }

/// Read the raw bytes of a zeroizing `SecretBytes` (test-only).
func keyBytes(_ secret: SecretBytes) -> [UInt8] { secret.withUnsafeBytes { Array($0) } }

/// Hex of a `SecretBytes`'s bytes.
func keyHex(_ secret: SecretBytes) -> String { Hex.encode(keyBytes(secret)) }

enum Hex {
	/// Decode a hex string to bytes. Traps on malformed input (test-only).
	static func decode(_ string: String) -> [UInt8] {
		precondition(string.count % 2 == 0, "odd-length hex: \(string)")
		var out = [UInt8]()
		out.reserveCapacity(string.count / 2)
		var index = string.startIndex
		while index < string.endIndex {
			let next = string.index(index, offsetBy: 2)
			out.append(UInt8(string[index..<next], radix: 16)!)
			index = next
		}
		return out
	}

	static func encode(_ bytes: [UInt8]) -> String {
		bytes.map { String(format: "%02x", $0) }.joined()
	}
}

/// Decodes a vector JSON resource bundled with the test target.
enum Vectors {
	static func load(_ name: String) throws -> [String: Any] {
		let url = Bundle.module.url(
			forResource: name, withExtension: "json", subdirectory: "Vectors")!
		let data = try Data(contentsOf: url)
		return try JSONSerialization.jsonObject(with: data) as! [String: Any]
	}

	/// Build the `PayloadInfo` described by a vector's `payload_info` block. A block
	/// with `segment_commitment` is a current-revision vector and must carry 0, the only
	/// value the library emits; a block without it is a draft-02 vector.
	static func payloadInfo(from v: [String: Any]) -> PayloadInfo {
		let pi = v["payload_info"] as! [String: Any]
		var info = PayloadInfo(
			aeadID: UInt16(pi["aead_id"] as! Int),
			segmentMax: UInt32(pi["segment_max"] as! Int),
			kdfID: UInt16(pi["kdf_id"] as! Int),
			snapID: UInt16(pi["snap_id"] as! Int),
			nonceMode: PayloadInfo.NonceMode(
				rawValue: UInt8(pi["nonce_mode"] as! Int))!,
			epochLength: UInt8(pi["epoch_length"] as! Int),
			salt: Hex.decode(pi["salt_hex"] as! String)
		)
		if let commitment = pi["segment_commitment"] as? Int {
			precondition(commitment == 0, "vector sets segment_commitment")
		} else {
			info.wireRevision = .draft02SealSimple
		}
		return info
	}

	/// The vector's protocol ID.
	static func protocolID(from v: [String: Any]) -> [UInt8] {
		Array((v["protocol_id"] as! String).utf8)
	}

	/// Build the `PayloadSchedule` for a vector, under the vector's protocol ID.
	static func schedule(from v: [String: Any]) throws -> PayloadSchedule {
		try PayloadSchedule(
			protocolID: protocolID(from: v),
			cek: SymmetricKey(data: Hex.decode(v["cek_hex"] as! String)),
			payloadInfo: payloadInfo(from: v)
		)
	}

	/// The vector's segments: the `segments` array, or the lone `segment_0` of the
	/// draft-02 F.23 file.
	static func segments(from v: [String: Any]) -> [[String: Any]] {
		if let list = v["segments"] as? [[String: Any]] { return list }
		var seg = v["segment_0"] as! [String: Any]
		seg["index"] = 0
		return [seg]
	}

	/// Concatenated `ct || tag` for a segment dictionary.
	static func ciphertextWithTag(_ seg: [String: Any]) -> [UInt8] {
		Hex.decode(seg["ciphertext_hex"] as! String) + Hex.decode(seg["tag_hex"] as! String)
	}
}
