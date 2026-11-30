import Crypto
import Foundation

enum Hex {
	static func decode(_ string: String) -> [UInt8] {
		func nibble(_ c: UInt8) -> UInt8 { c <= 0x39 ? c - 0x30 : c - 0x61 + 10 }
		let digits = Array(string.utf8)
		return stride(from: 0, to: digits.count, by: 2).map {
			nibble(digits[$0]) << 4 | nibble(digits[$0 + 1])
		}
	}

	static func encode(_ bytes: [UInt8]) -> String {
		bytes.map { String(format: "%02x", $0) }.joined()
	}
}

/// A golden object the shipped code produced, with everything needed to reproduce it.
struct Golden {
	let aeadID: UInt16
	let kdfID: UInt16
	let cek: SymmetricKey
	let salt: [UInt8]
	let associatedData: Data
	let plaintext: Data
	let object: Data
	/// Present for the at-rest blob, which shipped inside a version-1 envelope.
	let envelopePrefix: Data?

	init(_ name: String) throws {
		let url = Bundle.module.url(
			forResource: name, withExtension: "json", subdirectory: "Vectors")!
		let json =
			try JSONSerialization.jsonObject(with: Data(contentsOf: url))
			as! [String: Any]
		aeadID = UInt16(json["aead_id"] as! Int)
		kdfID = UInt16(json["kdf_id"] as! Int)
		cek = SymmetricKey(data: Hex.decode(json["cek_hex"] as! String))
		salt = Hex.decode(json["salt_hex"] as! String)
		associatedData = Data((json["global_associated_data_utf8"] as! String).utf8)
		let count = (json["plaintext"] as! [String: Any])["byte_count"] as! Int
		plaintext = Data((0..<count).map { UInt8($0 % 251) })
		object = Data(Hex.decode(json["stored_object_hex"] as! String))
		envelopePrefix = (json["envelope_prefix_hex"] as? String).map {
			Data(Hex.decode($0))
		}
	}
}
