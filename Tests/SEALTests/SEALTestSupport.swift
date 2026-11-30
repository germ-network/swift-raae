import Foundation
import RAAE
import SEAL
import TestSupport

extension Vectors {
	/// The vector's segments as engine values (`ct || tag`; nonce present only in
	/// random mode).
	static func sealedSegments(from v: [String: Any]) -> [SealedSegment] {
		(v["segments"] as! [[String: Any]]).map { seg in
			let nonceHex = seg["nonce_hex"] as? String
			let pi = v["payload_info"] as! [String: Any]
			let derived = (pi["nonce_mode"] as! Int) == 1
			return SealedSegment(
				position: SegmentPosition(
					index: UInt64(seg["index"] as! Int),
					isFinal: (seg["is_final"] as! Int) == 1),
				nonce: derived ? nil : nonceHex.map(Hex.decode),
				ciphertext: Hex.decode(seg["ciphertext_hex"] as! String)
					+ Hex.decode(seg["tag_hex"] as! String))
		}
	}

	/// The vector's keyed snapshot (`snap_acc`).
	static func snapshot(from v: [String: Any]) -> [UInt8] {
		Hex.decode((v["snapshot"] as! [String: Any])["snap_acc_hex"] as! String)
	}
}
