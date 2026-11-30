import Crypto
import Foundation
import RAAE
import SEAL

/// Reading and writing the `SEAL-simple` objects that shipped clients produced under
/// draft-sullivan-cfrg-raae-02.
///
/// Those objects predate the `segment_commitment` element that
/// draft-sullivan-cfrg-raae-04 added to `payload_info`, so a current configuration
/// rejects them at the commitment check, and they reject a current one in turn.
/// Everything else about them (the reduced immutable linear layout, the envelope
/// prefix apart from its version octet) is unchanged, so a legacy configuration is
/// an ordinary ``SEALConfiguration`` whose key schedule follows the older draft.
extension SEALConfiguration {
	/// `SEAL-simple(aead_id, kdf_id)` as draft-sullivan-cfrg-raae-02 derived it:
	/// `SEAL-RO-v1`, 65536, derived nonce, epoch_length 32, no snapshot.
	///
	/// Every entry point (``seal(_:cek:globalAssociatedData:)``,
	/// ``open(_:cek:globalAssociatedData:)``, ``startEncryption(cek:globalAssociatedData:)``,
	/// ``startDecryption(cek:headerBlock:globalAssociatedData:)``,
	/// ``sealEnvelope(_:cek:globalAssociatedData:)``) then reads and writes the
	/// shipped format. Its envelopes carry version `0x01`.
	public static func draft02Simple(aeadID: UInt16, kdfID: UInt16) throws
		-> SEALConfiguration
	{
		try SEALConfiguration(scheme: .simple, aeadID: aeadID, kdfID: kdfID)
			.withWireRevision(.draft02SealSimple)
	}

	/// ``startDecryption(cek:headerBlock:globalAssociatedData:)``, falling back to
	/// the draft-02 derivation when the current commitment does not match.
	///
	/// For objects that carry nothing naming their revision, such as attachments
	/// sent without an envelope. The rule:
	/// - a current commitment mismatch retries under draft-02; every other current
	///   failure is thrown as is;
	/// - a draft-02 commitment mismatch throws `commitmentMismatch`, so a wrong key,
	///   wrong `G` or tampered header fails as it does without the fallback;
	/// - any other draft-02 failure is thrown as is.
	///
	/// No AEAD runs under either derivation before its commitment matches. A current
	/// mismatch costs one further schedule derivation, whichever revision the object is.
	///
	/// - Throws: `ScheduleError.invalidProfileTuple` before any work unless this is
	///   the `SEAL-simple` row (see ``draft02Simple(aeadID:kdfID:)``). On a draft-02
	///   configuration it reads draft-02 only.
	public func startDecryptionAcceptingDraft02(
		cek: SymmetricKey, headerBlock: Data, globalAssociatedData: Data = Data()
	) throws -> SEALReader {
		try acceptingDraft02 {
			try $0.startDecryption(
				cek: cek, headerBlock: headerBlock,
				globalAssociatedData: globalAssociatedData)
		}
	}

	/// ``open(_:cek:globalAssociatedData:)`` with the same fallback and receiver
	/// rules as ``startDecryptionAcceptingDraft02(cek:headerBlock:globalAssociatedData:)``.
	public func openAcceptingDraft02(
		_ storedObject: Data, cek: SymmetricKey, globalAssociatedData: Data = Data()
	) throws -> Data {
		try acceptingDraft02 {
			try $0.open(
				storedObject, cek: cek, globalAssociatedData: globalAssociatedData)
		}
	}

	/// Runs `attempt` under this configuration and, on a current commitment mismatch,
	/// under its draft-02 counterpart. The rule is stated on
	/// ``startDecryptionAcceptingDraft02(cek:headerBlock:globalAssociatedData:)``. The
	/// draft-02 configuration is built first, so a receiver that is not `SEAL-simple`
	/// throws before any work, and a draft-02 receiver makes a single attempt.
	private func acceptingDraft02<T>(_ attempt: (SEALConfiguration) throws -> T) throws -> T {
		let draft02 = try withWireRevision(.draft02SealSimple)
		if wireRevision == .draft02SealSimple { return try attempt(self) }
		do {
			return try attempt(self)
		} catch PayloadSchedule.CommitmentError.commitmentMismatch {
			return try attempt(draft02)
		}
	}
}

extension SEALEnvelope {
	/// ``parse(_:)`` that also admits version `0x01`, whose configuration then
	/// derives keys as draft-sullivan-cfrg-raae-02 did. The version octet is not
	/// authenticated, but it selects the key schedule, so relabelling an envelope
	/// fails the commitment check rather than opening under the other revision. A
	/// version-1 envelope for a row other than `SEAL-simple` throws
	/// `ScheduleError.invalidProfileTuple`.
	public static func parseAcceptingDraft02(_ bytes: Data) throws -> SEALEnvelope {
		try parse(bytes, acceptingDraft02: true)
	}
}
