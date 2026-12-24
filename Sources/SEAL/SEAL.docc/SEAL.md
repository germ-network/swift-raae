# ``SEAL``

The high-level engine for random-access authenticated encryption, per
[`draft-sullivan-cfrg-raae-04`](https://www.ietf.org/archive/id/draft-sullivan-cfrg-raae-04.txt)
and [`draft-sullivan-seal-concrete-01`](https://www.ietf.org/archive/id/draft-sullivan-seal-concrete-01.txt)
— the recommended product of this package. Section numbers below say which of the
two drafts they cite.

## Overview

The engine exposes the spec's lifecycle API (raae-04 §3.2–3.3: `StartEnc` / `EncSeg` /
`StartDec` / `DecSeg` / `RewriteSeg` / `SnapVerify`) and owns every sharp edge the
granular `RAAE` core leaves to its caller: nonce and salt generation, `nonce_mode`
and `snap_id` selection (pinned by profile, seal-concrete-01 §3.2), the raae-04 §5.8
usage budgets (hard caps), snapshot accounting (the raw accumulator never crosses the
API), and verify-before-decrypt (the only reader constructor checks the commitment).

```swift
import SEAL

// One configuration per suite — or use a named-instantiation preset (SEALScheme).
let config = try SEALConfiguration(
    profile: .readWrite,
    aeadID: 0x0002,   // AES-256-GCM
    kdfID: 0x0001,    // HKDF-SHA-256
    segmentMax: 16384)

// Author: the writer generates the salt and nonces, meters the budgets,
// and maintains the snapshot internally.
let cek = SEALConfiguration.generateCEK()
let writer = try config.startEncryption(cek: cek)
let segment = try writer.encrypt(
    plaintext, at: SegmentPosition(index: 0, isFinal: true))
let object = try writer.finalize()

// Read: the constructor verifies the commitment before anything decrypts.
let reader = try config.startDecryption(cek: cek, header: object.header)
try reader.verifySnapshot(object.snapshot!.keyedSnapshot, segments: [segment])
let back = try reader.decrypt(segment)

// Rewrite in place (SEAL-RW-v1 only): resume verifies the full read path first.
let rewriter = try config.resumeWriting(
    cek: cek, header: object.header, snapshot: object.snapshot!.keyedSnapshot,
    segments: [segment], usageState: object.usageState)
let (replacement, newSnapshot) = try rewriter.rewrite(newPlaintext, replacing: segment)
// newSnapshot is a SEALSnapshot: store its keyedSnapshot and wrappedAccumulator.
```

> Warning: Pre-release, tracking an early individual Internet-Draft. The API is
> unstable and the implementation is unaudited — not for production use.

## Host obligations

The engine authenticates what it is given; a few properties only the host can supply:

- **Store the CEK safely; one object per CEK+salt schedule.** The engine generates a
  fresh salt per object, so one CEK MAY seal many objects — but the CEK itself is
  the root secret. It is a zeroizing `SymmetricKey` in memory; how it is persisted is
  the host's concern.
- **Manage `G` out of band.** The global associated data (raae-04 §4.6) is bound into
  the commitment and never stored; the decryptor must re-supply the exact value, and a
  wrong `G` fails like a wrong key.
- **Snapshot freshness.** ``SEALReader/verifySnapshot(_:segments:)`` proves set
  integrity, not recency — a complete old `(segments, snapshot)` pair replays. Bind
  the snapshot to a version, or store it authenticated out of band.
- **Persist ``SEALUsageState`` for rewritable objects.** raae-04 §5.8.5 makes tracking
  a MUST, so the counters have to outlive the session; ``SEALConfiguration/resumeWriting(cek:header:snapshot:segments:usageState:globalAssociatedData:)``
  requires the counters back, and losing them means the object stays frozen. There
  is no mid-authoring resume: author each object in one session. For the
  AES-256-GCM-SIV derived-nonce suite the state also carries the per-index block
  totals of the raae-04 §5.8.7.4 object workload, and the writer freezes the object
  (``SEALError/workloadBudgetExceeded``) before that workload passes its limit.
- **Own what the engine cannot see.** The engine meters one object. Allocating the
  aggregate target across every object and key (raae-04 §5.8.2) is the consuming
  protocol's, and so is metering verification attempts: §5.8.7.4 counts their blocks
  in `L_obj`, "which the encryptor does not observe".
- **Know when content is expected.** A ``SEALConfiguration`` under `SEAL-RO-v1` runs no
  snapshot: it has no empty object, so truncation-to-empty is rejected, but a truncation
  to a shorter non-empty prefix that re-marks its last segment is authorized by the CEK
  holder and verifies. Whole-object integrity needs `SEAL-RW-v1`, ``SEALAttachment``
  with a trusted reference, or a layer above.
- **Own serialization, or use the immutable container.** The engine deals in values
  (``SealedObjectHeader``, ``SealedSegment``, ``SEALSnapshot``) and placement is the
  consuming protocol's job (raae-04 §2.1). Two layouts ship, each with the one
  instantiation that uses it. The first is the reduced immutable linear form (seal-concrete-01 §4.5) via ``SEALConfiguration/seal(_:cek:globalAssociatedData:)`` and
  ``SEALConfiguration/open(_:cek:globalAssociatedData:)``, which makes
  ``SEALScheme/simple`` a complete `SEAL-simple` instantiation. The second is the
  aligned layout of ``SEALAttachment``. Other seal-concrete-01 Table 10 rows
  are only claimable together with their bound layout.
- **Authenticate an attachment's reference.** ``SealedAttachment/reference`` is what
  makes ``SEALAttachment`` safe against someone who holds the CEK, so take it from an
  authenticated message, never from the object. Take the plaintext length from there
  too, and cap it: it decides how much a reader fetches and allocates. Sealing takes and
  returns whole values in memory; only opening is incremental.
- **Under the immutable container, completeness is the final segment.** Interior
  segments authenticate individually; only opening the last one with `is_final = 1`
  proves the object is whole (seal-concrete-01 §3.2). ``SEALLinearGeometry`` exists
  so a host can fetch and verify partially without losing that rule.
- **Record the suite, or let ``SEALEnvelope`` record it.** A stored object carries
  none: `kdf_id` fixes `Nh` and so the header width, so a reader needs the suite
  before it can locate the first segment, and a mismatch reports only a commitment
  failure (raae-04 §6.4). Either pin the suite in the host's own container or wrap the
  object in an envelope, which prefixes it with the parameters and leaves the
  seal-concrete-01 §4.5 bytes untouched. Envelopes this version writes carry version
  `0x02`, and ``SEALEnvelope/parse(_:)`` rejects version `0x01`.
- **Read objects written under draft-02 through `SEALDraft02`.** This version derives
  every key differently from earlier releases. `SEAL-simple` objects they wrote open
  only through the `SEALDraft02` product, which reads and writes that shipped format;
  other objects they wrote cannot be read.

## Topics

### Configuration

- ``SEALProfile``
- ``SEALScheme``
- ``SEALConfiguration``

### Authoring

- ``SEALWriter``
- ``SealedObject``
- ``SEALUsageState``

### Reading

- ``SEALReader``

### Rewriting

- ``SEALRewriter``

### Stored values

- ``SealedObjectHeader``
- ``SealedSegment``
- ``SEALSnapshot``

### Immutable container (seal-concrete-01 §4.5)

- ``SEALLinearGeometry``

### Attachments (seal-concrete-01 §7)

- ``SEALAttachment``
- ``SealedAttachment``
- ``SEALAttachmentGeometry``
- ``SEALAttachmentReader``

### Self-describing envelope

- ``SEALEnvelope``

### Errors

- ``SEALError``
