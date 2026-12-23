# swift-raae

A Swift implementation of **random-access authenticated encryption (raAE)** and the
**SEAL** construction (Segmented Encryption and Authentication Layer), per the IETF
drafts [`draft-sullivan-cfrg-raae-04`](https://www.ietf.org/archive/id/draft-sullivan-cfrg-raae-04.txt)
(the construction) and
[`draft-sullivan-seal-concrete-01`](https://www.ietf.org/archive/id/draft-sullivan-seal-concrete-01.txt)
(the cipher suites, profiles, layouts, snapshot authenticators and named instantiations).
Both are vendored as text under [`Spec/`](Spec/SOURCE.md), and citations in this
repository name the draft they cite.

> **Status: pre-1.0.** The engine is complete for both profiles — write-once and
> rewritable — and every cryptographic stage is pinned byte-exact against
> seal-concrete-01's Appendix D vectors or an independent computation. What is *not* settled is the target: both are
> individual Internet-Drafts (Informational, not CFRG-adopted) and are expected to
> change, so **stored bytes are not stable across draft revisions**. The move from
> draft-02 to raae-04 changed every derived key; the `SEALDraft02` product keeps the
> shipped draft-02 `SEAL-simple` format readable. See [`Spec/SOURCE.md`](Spec/SOURCE.md)
> for the pinned revisions and the resync procedure.

## What is raAE / SEAL?

raAE partitions a message into independently encryptable/decryptable **segments**,
enabling:

- **Random-access** encrypt/decrypt of individual segments without touching the whole
  object, in any order and in parallel.
- **Per-segment authenticity** via an AEAD tag on each segment.
- **In-place segment rewrites** with snapshot authentication to detect tampering.
- **Whole-object integrity** via an optional snapshot authenticator (added/dropped/
  reordered/modified segments are detected).

SEAL realises raAE from a parameterized KDF key schedule, a per-segment AEAD, a
commitment binding the key + parameters, and a snapshot over the segments: a masked
multiset hash for rewritable objects, an epoch digest tree for attachments.

## Design

The package is structured to mirror the drafts' own parameterization over a suite
table: pluggable `AEAD` and `KDF` protocols, with **[swift-crypto](https://github.com/apple/swift-crypto)**
as the cross-platform backend. AES-256-GCM-SIV — the misuse-resistant suite derived
nonce mode requires under a rewritable profile — comes from its `_CryptoExtras` module.
No suite is hand-rolled: AEGIS and TurboSHAKE have no vetted Swift backend and stay
unregistered until one exists, slotting in behind the same protocols when it does
([`Spec/STAGE4-FEASIBILITY.md`](Spec/STAGE4-FEASIBILITY.md)).

Platforms: macOS, iOS, and Linux (via swift-crypto).

## Usage

Three products ship from this package:

- **`SEAL`** — the high-level engine most consumers want.
- **`RAAE`** — the granular byte-exact core it is built on, for implementers and
  vector tooling.
- **`SEALDraft02`** — reads and writes the `SEAL-simple` objects and version-1
  envelopes that earlier releases (draft-02) produced, so a host can keep reading what
  it already stored while it moves to the current format.

```swift
import SEAL

// One configuration per suite: nonce mode and snapshot follow the profile
// (seal-concrete-01 §3.2).
let config = try SEALConfiguration(
    profile: .readWrite,
    aeadID: 0x0002,   // AES-256-GCM
    kdfID: 0x0001,    // HKDF-SHA-256
    segmentMax: 16384)

// Author: the writer generates the salt and nonces, meters the raae-04 §5.8 budgets,
// and maintains the snapshot internally.
let cek = SEALConfiguration.generateCEK()
let writer = try config.startEncryption(cek: cek)
let segment = try writer.encrypt(
    plaintext, at: SegmentPosition(index: 0, isFinal: true))
let object = try writer.finalize()   // header + SEALSnapshot to store with the segments

// Read: the only reader constructor verifies the commitment first (raae-04 §4.6).
let reader = try config.startDecryption(cek: cek, header: object.header)
try reader.verifySnapshot(object.snapshot!.keyedSnapshot, segments: [segment])
let back = try reader.decrypt(segment)
```

A `SEALSnapshot` holds the `Nh`-octet keyed snapshot, which verification and
`resumeWriting` take, and `wrapped_acc`, the masked accumulator a layout stores
beside it (seal-concrete-01 §5.1). The unmasked accumulator never leaves the engine.

For write-once content there is a one-call container — the reduced immutable linear
layout (seal-concrete-01 §4.5), which together with the `.simple` preset is the
`SEAL-simple(aead_id, kdf_id)` named instantiation (seal-concrete-01 §7):

```swift
let config = try SEALConfiguration(scheme: .simple, aeadID: 0x0002, kdfID: 0x0001)
let cek = SEALConfiguration.generateCEK()

let object = try config.seal(payload, cek: cek)   // salt ‖ commitment ‖ segments
let back = try config.open(object, cek: cek)      // commitment checked before any segment
```

Large objects need not be held whole. Geometry comes from the byte count alone, so a
client can fetch and open one segment at a time — and resume an interrupted download:

```swift
let geometry = try config.linearGeometry(objectByteCount: contentLength)
let index = UInt64(5_000 / config.segmentMax)   // segment holding plaintext offset 5_000
let bytes = try await fetch(range: geometry.byteRange(ofSegment: index)!)

let reader = try config.startDecryption(cek: cek, headerBlock: headerBytes)
let chunk = try reader.decrypt(block: bytes, at: geometry.position(ofSegment: index)!)
```

This container carries no snapshot, so completeness rests on the final
segment opening with `is_final = 1`; an interior block proves nothing about
completeness.

A stored object carries no suite descriptor — `kdf_id` fixes the header width, so a
reader must know the suite before it can find the first segment. `SEALEnvelope` adds a
15-octet prefix that carries it, so a blob is self-describing and readable without a
configuration in hand: `config.envelopePrefix` is the prefix to store ahead of an
object, and `SEALEnvelope.parse` resolves the suite from it.

```swift
let blob = try config.envelopePrefix + config.seal(payload, cek: cek)
let envelope = try SEALEnvelope.parse(blob)   // suite resolved from the prefix
let back = try envelope.configuration.open(
    blob.dropFirst(envelope.objectOffset), cek: cek)
```

The prefix is our framing, not the drafts' (seal-concrete-01 §4 mandates no layout and
leaves this layer to the consuming protocol); drop `objectOffset` octets and the
remainder is the unmodified reduced linear object other implementations read. It is
unauthenticated but commitment-bound: every field it declares feeds key derivation,
so altering one fails the commitment before any AEAD operation rather than downgrading
anything. Envelopes are written at version `0x02`; `SEALEnvelope.parse` rejects the
draft-02 version `0x01`.

### Attachments checked against a reference

`SEALAttachment` is the `SEAL-attachment(aead_id, kdf_id)` named instantiation
(seal-concrete-01 §7), for write-once content that one party stores and another opens
as it arrives. Sealing returns the object and, apart from it, a reference of
`32 + 2 * Nh` octets that authenticates every segment:

```swift
let scheme = try SEALAttachment(aeadID: 0x0002, kdfID: 0x0001)
let sealed = try scheme.seal(photo, cek: cek)
// Store sealed.object anywhere. Send sealed.reference, the CEK and photo.count in an
// encrypted and authenticated message.

// `length` comes from that message: cap it before fetching or allocating by it.
let geometry = try scheme.geometry(plaintextByteCount: length)
let reader = try scheme.startDecryption(
    cek: cek, trustedReference: reference, plaintextByteCount: length,
    header: try await fetch(range: 0..<geometry.headerByteCount))
for index in 0..<geometry.segmentCount {
    let bytes = try await fetch(range: geometry.ciphertextRange(ofSegment: index)!)
    let chunk = try reader.decrypt(bytes, ofSegment: index)
}
```

Each segment is checked against the reference before it is decrypted, so nobody can
substitute other content, not even someone who holds the CEK. Segments open in any
order. `LongHash` computes the drafts' `LH` incrementally, for a protocol that also
wants a digest over the whole object or a prefix of it.

### Reading what earlier releases wrote

Earlier releases implemented draft-02, whose `payload_info` lacks raae-04's
`segment_commitment` element, so every key they derived differs from today's.
`SEALDraft02` covers the `SEAL-simple` format they shipped:

```swift
import SEAL
import SEALDraft02

// A bare object of unknown revision: tries raae-04, and on a commitment mismatch
// retries under draft-02. Any other failure is reported as is.
let current = try SEALConfiguration(scheme: .simple, aeadID: 0x001D, kdfID: 0x0001)
let back = try current.openAcceptingDraft02(object, cek: cek)

// A version-1 envelope: parse it, then open with the configuration it names.
let envelope = try SEALEnvelope.parseAcceptingDraft02(blob)
let payload = try envelope.configuration.open(
    blob.dropFirst(envelope.objectOffset), cek: cek)

// Writing the shipped format, for readers that have not moved yet.
let legacy = try SEALConfiguration.draft02Simple(aeadID: 0x001D, kdfID: 0x0001)
let oldFormat = try legacy.seal(payload, cek: cek)
```

## Building

```sh
swift build
swift test
```

## Implementation status

| Stage | Scope | Status |
|-------|-------|--------|
| 0 | Repo bootstrap, package scaffold, CI | ✅ |
| 1 | AEAD/KDF protocols, KDF framing, swift-crypto backends | ✅ |
| 2a | Key schedule, commitment, single-segment (random nonce) | ✅ |
| 2b | Epoch keys, derived nonce mode, multi-segment | ✅ |
| 3 | Snapshot authenticator, rewrite/verify | ✅ |
| 4 | AES-256-GCM-SIV (MRAE); AEGIS/TurboSHAKE deferred | ✅ |
| 5 | Public engine API, DocC, property tests, 0.0.1 | ✅ |
| SEAL A–B | Two-product split; SEAL configuration + writer/reader lifecycle | ✅ |
| SEAL C | RW rewriter (RewriteSeg + snapshot rebind, D.17.1-pinned); seal-concrete-01 §7 scheme presets | ✅ |
| SEAL D3 | Immutable linear container (seal-concrete-01 §4.5), D.23-pinned; `SEAL-simple` claimable | ✅ |
| — | `SEALEnvelope`: self-describing suite prefix over the container | ✅ |
| — | raae-04 / seal-concrete-01 resync; derived-nonce MRAE object workload; `SEALDraft02` | ✅ |
| — | `SEALAttachment`: `SEAL-attachment` with the epoch digest tree and the aligned layout | ✅ |
| SEAL D1/D2/D4–D6 | Hedged + plaintext-bound nonces, extend/truncate, digest overloads | planned |

Suite coverage: **AEAD** AES-128/256-GCM, ChaCha20-Poly1305, AES-256-GCM-SIV; **KDF**
HKDF-SHA-256/384/512. AEGIS and TurboSHAKE are documented future work
([`Spec/STAGE4-FEASIBILITY.md`](Spec/STAGE4-FEASIBILITY.md)). Snapshot authenticators:
none (`0x0000`), the masked multiset hash (`0x0001`) and, in `SEALAttachment` alone, the
epoch digest tree (`0x0003`), whose public snapshot is not implemented. The aligned
layout ships for `SEALAttachment` only. The digest transcript, the append-only profile
and the split and append-log layouts are not implemented.

Every cryptographic stage is validated **byte-exact** against seal-concrete-01's
Appendix D test vectors (vendored under `Tests/TestSupport/Vectors/`): D.1, D.5, D.9,
D.16.1, D.17.1, the D.21 epoch digest tree components and the D.23 `SEAL-simple`
end-to-end KAT. The draft's own vector file is not published, so these are transcribed
from the text and cross-checked by `Spec/tools/` (see [`Spec/SOURCE.md`](Spec/SOURCE.md)).
The drafts have no end-to-end `SEAL-attachment` vector, so whole objects are checked
against an independent Python computation instead. The draft-02 F.23 vector and
two golden objects from the shipped format pin `SEALDraft02`.

## Contributing and Collaboration

We welcome contributions! Please follow our
[guidelines for contributing code](./CONTRIBUTING.md).

Germ has adopted the [Contributor Covenant](./CODE_OF_CONDUCT.md) code of conduct.

## License

[MIT](./LICENSE).
