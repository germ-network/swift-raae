---
"@germ-network/swift-raae": minor
---

Add `SEALAttachment`, the `SEAL-attachment(aead_id, kdf_id)` named instantiation of
seal-concrete-01 §7.

`seal` returns the object and, apart from it, a reference that authenticates every
segment. A reader that gets the reference from an authenticated source opens segments in
any order as they arrive, and nobody can substitute other content, not even someone who
holds the CEK. `SEALAttachmentGeometry` gives the byte ranges to fetch.

Also new:

- `LongHash` computes the drafts' `LH` incrementally.
- `SnapID.epochDigestTree` (`0x0003`) is a known `snap_id`. `PayloadSchedule` accepts it
  under `SEAL-RO-v1` and throws `invalidProfileTuple` under `SEAL-RW-v1` or a custom protocol
  ID; it used to throw `unsupportedSnapID`.
- `SEALError` gains `referenceByteCountMismatch`, `headerByteCountMismatch` and
  `unsupportedPlaintextByteCount`. An exhaustive `switch` over it needs the new cases.

Existing formats are unchanged.
