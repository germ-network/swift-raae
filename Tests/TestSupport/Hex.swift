/// Hex encoding for test vectors.
package enum Hex {
	/// Decode a hex string to bytes. Traps on malformed input (test-only).
	package static func decode(_ string: String) -> [UInt8] {
		func nibble(_ c: UInt8) -> UInt8 {
			switch c {
			case 0x30...0x39: c - 0x30
			case 0x61...0x66: c - 0x61 + 10
			case 0x41...0x46: c - 0x41 + 10
			default: preconditionFailure("not a hex digit: \(c)")
			}
		}
		let digits = Array(string.utf8)
		precondition(digits.count % 2 == 0, "odd-length hex")
		return stride(from: 0, to: digits.count, by: 2).map {
			nibble(digits[$0]) << 4 | nibble(digits[$0 + 1])
		}
	}

	package static func encode(_ bytes: [UInt8]) -> String {
		let digits = Array("0123456789abcdef".utf8)
		var out = [UInt8]()
		out.reserveCapacity(bytes.count * 2)
		for byte in bytes {
			out.append(digits[Int(byte >> 4)])
			out.append(digits[Int(byte & 0x0F)])
		}
		return String(decoding: out, as: UTF8.self)
	}
}
