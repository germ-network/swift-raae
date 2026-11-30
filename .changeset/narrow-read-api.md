---
"@germ-network/swift-raae": minor
---

Narrow the public SEAL read API to the path that partial and whole-object reads use.

These symbols are now `package`-scoped and no longer visible to dependents:

- `SEALLinearPrefix` and `SEALConfiguration.parsePrefix(_:)`
- `SEALConfiguration.startDecryption(cek:objectPrefix:globalAssociatedData:)`
- `SEALEnvelope.parsePrefix(_:)`, `SEALEnvelope.geometry(envelopeByteCount:)`,
  `SEALEnvelope.open(_:cek:globalAssociatedData:)` and both
  `SEALEnvelope.startDecryption(…)` overloads
- `SEALConfiguration.sealEnvelope(_:cek:globalAssociatedData:)`
- `SEALLinearGeometry.plaintextByteCount`, `plaintextRange(ofSegment:)`,
  `segmentIndex(containingPlaintextOffset:)` and `baseOffset`

**Migration.** Read part of an object with
`SEALConfiguration.startDecryption(cek:headerBlock:globalAssociatedData:)`, `SEALReader.decrypt(block:at:)`
and `linearGeometry(objectByteCount:)` (`byteRange(ofSegment:)`, `position(ofSegment:)`,
`blockStride`); derive a plaintext offset's segment as `offset / segmentMax`. For an
envelope, write `envelopePrefix` followed by the sealed object, and read it with
`SEALEnvelope.parse` and the envelope's `configuration`.
