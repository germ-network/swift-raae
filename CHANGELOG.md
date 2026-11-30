# @germ-network/swift-raae

## 0.4.0

### Minor Changes

- [#29](https://github.com/germ-network/swift-raae/pull/29) [`5ffcedb`](https://github.com/germ-network/swift-raae/commit/5ffcedb8aa062d8838ee56c9bf8f20aadab88b17) Thanks [@germ-mark](https://github.com/germ-mark)! - Remove the stale `RAAE.version` constant.

  It was documented as the package version but was frozen at `"0.0.1"` from the commit
  that introduced it: changesets only edits `package.json`, and nothing in the package,
  its tests, or its docs ever read it — so it drifted through the 0.1.0, 0.2.0 and 0.3.0
  releases unnoticed. A runtime version accessor is not cheaply derivable in a SwiftPM
  library (no bundle to read it from), so the honest options were to delete it or to
  generate it at release time; this deletes it. `RAAE.targetedDraft` remains, and is
  maintained.

- [#32](https://github.com/germ-network/swift-raae/pull/32) [`04599ca`](https://github.com/germ-network/swift-raae/commit/04599cadec2273fdcf9eb5d8ed9d9301c7100f68) Thanks [@germ-mark](https://github.com/germ-mark)! - Narrow the public SEAL read API to the path that partial and whole-object reads use.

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

- [#31](https://github.com/germ-network/swift-raae/pull/31) [`2314e9b`](https://github.com/germ-network/swift-raae/commit/2314e9b498b07a311beb941ecfd89dfa29de3a98) Thanks [@germ-mark](https://github.com/germ-mark)! - Target draft-sullivan-cfrg-raae-04 and draft-sullivan-seal-concrete-01, and add a
  `SEALDraft02` product for the draft-02 `SEAL-simple` format earlier releases shipped.

  This release is breaking on the wire and in the API.

  **Migration**

  - **Every derived key changes.** `payload_info` gains the raae-04 `segment_commitment`
    element (always `0x00` here), and the snapshot key label is now `"snap_key"`.
    Objects written by earlier releases no longer open through `RAAE` or `SEAL`.
    `SEAL-simple` objects open through `SEALDraft02`; nothing else written before this
    release can be read.
  - **The masked multiset hash API is narrower.** `snapshotTag`, `mask` and
    `snapshotValue` are removed, and `contribution`, `accumulator` and
    `rewrittenAccumulator` are no longer public: seal-concrete-01 §5.1 forbids surfacing
    the accumulator or a contribution. `verify(snapshot:segments:)` now compares the
    `Nh`-octet keyed snapshot, not `wrapped_acc || snapshot_tag`.
  - **`SEALSnapshot`.** `SealedObject.snapshot` and `SEALRewriter.rewrite` return a
    `SEALSnapshot` (`keyedSnapshot`, `wrappedAccumulator`). `SEALReader.verifySnapshot`
    and `resumeWriting(…snapshot:…)` take its `keyedSnapshot`.
  - **Usage state.** For the AES-256-GCM-SIV derived-nonce suite the writer now meters
    the raae-04 §5.8.7.4 object workload. `SEALUsageState.segmentWrites` is replaced by
    `pairBlocks`, `SEALError.segmentBudgetExceeded` by `workloadBudgetExceeded`, and
    `UsageBudget.perSegmentLog2` by `workloadLimit` and `accountedBlocks(…)`.
  - **Envelopes are version 2.** `SEALEnvelope.currentVersion` is `0x02`, and the public
    `parse` rejects version `0x01`; read those through `SEALDraft02`.
  - **Stricter objects.** A `SEAL-RO-v1` object with no segments is rejected on write as
    well as on read, and a segment set whose indices are not exactly `0..n_seg-1` fails
    verification, finality and `finalize`. `SEAL-AO-v1` is rejected as unsupported
    (`ScheduleError.unsupportedProtocolID`). The core now admits `SEAL-RO-v1` with the
    masked multiset hash, as seal-concrete-01 Table 5 does.
  - **Named instantiations keep their row's epoch_length** under every cipher suite;
    the 256-bit-nonce override is gone.
  - **`SEALDraft02`** adds `SEALConfiguration.draft02Simple(aeadID:kdfID:)`,
    `startDecryptionAcceptingDraft02(cek:headerBlock:globalAssociatedData:)`,
    `openAcceptingDraft02(_:cek:globalAssociatedData:)` and
    `SEALEnvelope.parseAcceptingDraft02(_:)`. The accepting openers try raae-04 first
    and fall back to draft-02 only on a commitment mismatch.

## 0.3.0

### Minor Changes

- [#27](https://github.com/germ-network/swift-raae/pull/27) [`ff42c3d`](https://github.com/germ-network/swift-raae/commit/ff42c3dd1c28536b4f0a456acedf5547a72bc459) Thanks [@germ-mark](https://github.com/germ-mark)! - Adopt swift-crypto 5.0 and `swift-secret-bytes` 0.5, moving the remaining secret
  material out of plain heap `[UInt8]` and into zeroizing custody. The wire format is
  unchanged: every Appendix F vector still derives byte-identical keys, commitments,
  segments, and snapshots.

  **Three breaking API changes.**

  - **The CEK is a `SymmetricKey`, not `[UInt8]`/`Data`.** Every public entry point —
    `PayloadSchedule.init(cek:)`/`startDecrypt(cek:)`, the SEAL engine's
    `startEncryption`/`resumeWriting`/`startDecryption`, and the `Data`-based container and
    envelope entry points (`seal`/`open`/`sealEnvelope`/`SEALEnvelope.open`/`startDecryption`)
    — now takes a `SymmetricKey`; `SEALConfiguration.generateCEK()` returns one. A host
    holding raw CEK bytes bridges once at its call site with `SymmetricKey(data:)`. The CEK
    never crosses the public surface as an unscrubbed array, and it flows into derivation
    with no byte conversion at all. `invalidCEKLength` is preserved via
    `cek.bitCount == 256`.

  - **`KeyDerivation` narrows `ikm` from `[[UInt8]]` to a single `SymmetricKey`.** Every
    derivation in the draft mixes exactly one secret, so the list form only ever held one
    element; `info` stays a list. Implementations of the protocol must update. `Framing`
    is unchanged and still encodes each `info` element individually.

  - **`Segment.derivedNonce(nonceBase:)` takes a `SecretBytes`, not `[UInt8]`.** The
    draft's §4.5.3 primitive stays public for implementers and vector tooling; a caller
    holding the nonce base as bytes wraps it once with `SecretBytes(bytes:)`. `nonce_base`
    is a _nonce_, not a key — it is never passed to a key-taking API — so it is held in
    `SecretBytes` custody rather than `SymmetricKey`, exactly as the accumulator is. The
    _returned_ nonce stays `[UInt8]`: AEAD security requires nonce _uniqueness_, not secrecy,
    and the value is an immediate AEAD input. It is a masked copy of the base — low 8 octets
    XORed, the rest copied verbatim — which `Spec/NOTES.md` records as the honest limit.

  **Platform floor.** The deployment floor rises to **macOS 15 / iOS 18** (was 14/17),
  forced by `swift-secret-bytes` 0.5, and the package now needs a Swift 6.2 toolchain.
  The CI Linux container moves to `swift:6.2`.

  **Internal custody.** The HKDF framing tail (`frame(ikm)`), the snapshot accumulator
  held by `SEALWriter`/`SEALRewriter` (now `SecretBytes` — optional on the writer, nil
  when the profile runs no snapshot authenticator), and the `nonce_base` XOR are
  built in zeroizing storage on platforms whose CryptoKit exposes swift-crypto 5.0's span
  surface (macOS 27 / iOS 27 and newer), with the previous array path as the fallback
  below that. The per-segment AEAD gains an internal in-place span fast path over GCM and
  ChaChaPoly — the public `AEAD` protocol does not change, and `AES.GCM._SIV` (no span
  surface) keeps its existing path. A package-scoped seam (`forceArrayPath`) lets the two
  paths be diffed in-process; both reproduce the published vectors exactly.

## 0.2.0

### Minor Changes

- [#23](https://github.com/germ-network/swift-raae/pull/23) [`15c13b5`](https://github.com/germ-network/swift-raae/commit/15c13b540916d8a556d0ce5ece9fbbbb18758723) Thanks [@germ-mark](https://github.com/germ-mark)! - Add `SEALEnvelope`, a self-describing wrapper that carries the cipher suite alongside a
  stored object, so a blob can be read without a `SEALConfiguration` supplied from
  application context.

  ```
  envelope = magic(4) || version(1) || profile(1) || aead_id(2) || kdf_id(2)
             || segment_max(4) || epoch_length(1) || object
  ```

  A bare object carries no suite descriptor, and `kdf_id` fixes `Nh` and so the header
  width — a reader must already know the suite to locate the first segment, and a
  parameter mismatch reports only a commitment failure without naming the field (§6.3).
  `SEALConfiguration.sealEnvelope(_:cek:globalAssociatedData:)` and the static
  `SEALEnvelope.parse`/`open`/`startDecryption` close that gap. `SEALEnvelope.geometry(envelopeByteCount:)`
  and `SEALEnvelope.parsePrefix(_:)` return byte offsets addressing the envelope, so range
  requests and interrupted-download resumes work against the stored blob unmodified — the
  natural pairing for this format, since the prefix arrives in the opening chunk and names
  the suite before any configuration exists.

  This framing is ours, not the draft's — §4.11 delegates the layer to the consuming
  protocol — and it is additive: dropping `objectOffset` octets leaves the §4.11.4 object
  byte-identical to what `seal` produces, which is what other implementations read. The
  prefix is unauthenticated but commitment-bound: every field it declares feeds key
  derivation (the suite through `payload_info`, the profile through `protocol_id`), so
  altering one fails the commitment before any AEAD operation rather than downgrading
  anything. Parsing allowlists each field first and reports the offending one by name,
  per §6.3. Read-only in v1; the profile octet is reserved for a future read-write layout.

  `segment_max` is held to SEAL's §4.10 values (16384, 65536) on both encode and parse —
  stricter than the core's power-of-two ≥ 4096 (§4.2.1), so no configuration can emit an
  envelope its own parser would reject. Bare `seal`/`open` keep the looser rule.

  New `SEALError` cases: `invalidEnvelopeMagic`, `truncatedEnvelope`,
  `unsupportedEnvelopeVersion`, `unsupportedEnvelopeProfile`, `unsupportedEnvelopeSegmentMax`.
  `SEALLinearGeometry` gains `baseOffset` (0 for a bare object), which
  `byteRange(ofSegment:)` includes and the plaintext-space accessors do not.

## 0.1.0

### Minor Changes

- [#19](https://github.com/germ-network/swift-raae/pull/19) [`07167e6`](https://github.com/germ-network/swift-raae/commit/07167e61f7a5c52c089255c7349a062c2f6adea0) Thanks [@germ-mark](https://github.com/germ-mark)! - Resync the conformance target to the published draft-sullivan-cfrg-raae-02 (2026-07-13).

  **Breaking:** `SEALScheme` follows draft-02's named-instantiation rename — `.attachment`
  → `.simple` (draft-02 `SEAL-simple`, the `SEAL-RO-v1` write-once preset) and `.simple`
  → `.editable` (draft-02 `SEAL-editable`, the `SEAL-RW-v1` 65536 random preset). draft-02
  reassigns the name `SEAL-attachment` to a new epoch-digest-tree scheme this engine does
  not implement.

  Everything implemented is byte-identical between draft-01/-latest and -02, so the deltas
  are: the rename above; the test vectors' move to Appendix F (E.1→F.1, E.5→F.5, E.9→F.9,
  E.16.1→F.16.1, E.17.1→F.17.1, E.20.1→F.22.1); the newly-vendored **F.23** `SEAL-simple`
  end-to-end KAT (schedule, derived nonce, segment, and stored object, cross-checked
  against an independent from-scratch KDF); and documentation of draft-02's `snap_id`
  0x0002 (digest transcript) / 0x0003 (epoch digest tree) and AEAD `AEGIS-256X2` (0x0024),
  all unimplemented and rejected. `RAAE.targetedDraft` now reads
  `draft-sullivan-cfrg-raae-02 (2026-07-13)`.

- [#11](https://github.com/germ-network/swift-raae/pull/11) [`660abb9`](https://github.com/germ-network/swift-raae/commit/660abb9885cf6e7da3fa4da0230f22d692da7486) Thanks [@germ-mark](https://github.com/germ-mark)! - Security review follow-ups M2–M4:

  - M2: `PayloadSchedule.startDecrypt(...)` re-derives and constant-time-verifies the
    published commitment before returning a schedule (the recommended safe path; enforced
    by convention, not the type system). `verifyCommitment(_:)` is the standalone §4.6 check.
  - M3: usage-limit support (§5.9). `PayloadSchedule.usageBudget(...)` returns the per-key
    log2 bounds; the opt-in `PayloadEncryptor` meters per-epoch-key (and, in derived mode,
    per-segment) encryptions with warn/enforce policies, delegating to the byte-exact
    segment statics. Counter state round-trips via `persistableState` / `seed(...)`.
  - M4: derived key material is no longer on the public API (§5.8) and is held as zeroizing
    `SymmetricKey`; `AEAD.seal/open` take `SymmetricKey`.

  BREAKING: PayloadSchedule no longer vends payloadKey/snapKey/nonceBase/segmentKey, and the
  AEAD protocol's key parameters are now SymmetricKey.

- [#20](https://github.com/germ-network/swift-raae/pull/20) [`6900301`](https://github.com/germ-network/swift-raae/commit/6900301055d049e890cbe238e1f06ce26e443880) Thanks [@germ-mark](https://github.com/germ-mark)! - Ship the reduced immutable linear layout (§4.11.4) as the adopter API, so
  `SEALScheme.simple` plus the container is now a complete `SEAL-simple(aead_id, kdf_id)`
  named instantiation rather than a parameter preset.

  ```
  object = salt(32) || commitment(Nh) || (ct_0||tag_0) || ... || (ct_{n-1}||tag_{n-1})
  ```

  `SEALConfiguration.seal(_:cek:globalAssociatedData:)` / `open(_:cek:globalAssociatedData:)`
  are one-call whole-payload operations over `Foundation.Data` (the engine and core stay
  `[UInt8]`). Because large objects should not have to be held whole, the pieces beneath
  them are public too: `SealedObjectHeader.encoded` and `parseHeader` for the stored
  header block, `SEALLinearGeometry` (`linearGeometry(objectByteCount:)`) which maps
  segments to byte ranges — and to raw plaintext offsets — from a byte count alone,
  `SEALReader.decrypt(block:at:)` for random access, and `SEALLinearPrefix`/`parsePrefix`
  for interrupted downloads, which reports how many blocks are provably interior and
  where to resume.

  Nothing but salt, commitment and segments is on the wire: no magic, version, segment
  count, length prefixes, `is_final` octet, or `payload_info`. Boundaries are implicit
  (non-final segments are full `segment_max`), and finality is bound in the derived
  nonce, so completeness is proven by the last segment opening under `is_final = 1` —
  the truncation defense under `SEAL-RO-v1`, where no snapshot runs. Pinned byte-exact
  against the F.23 KAT in both directions.

  Deliberate deviation: the spec permits `n_seg = 0`, but an empty object is
  indistinguishable from one whose segments were all deleted, so `seal` always emits at
  least one (possibly empty) final segment and `open` rejects zero-segment objects
  (`SEALError.emptyImmutableObject`). Prefix parsing still accepts a header with no
  segments — a partial download claims nothing about completeness.

  New `SEALError` cases: `immutableLayoutRequiresReadOnlyProfile`, `truncatedHeaderBlock`,
  `malformedSegmentation`, `emptyImmutableObject`. The layout was implemented against
  draft-02 directly: §4.11 is the one section that drifted from the vendored 2026-07-06
  snapshot (see `Spec/SOURCE.md`).

- [#15](https://github.com/germ-network/swift-raae/pull/15) [`ad7bea0`](https://github.com/germ-network/swift-raae/commit/ad7bea01d344574b06f5b49e5aaa034e6c703a72) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage B of the two-product construction: the SEAL engine's configuration and
  writer/reader lifecycle, shaped by the spec's abstract API (§3.2–3.3) and procedures
  (§4.9). Every misuse edge the 0.0.1 review closed with runtime guards is
  unrepresentable at this layer:

  - `SEALConfiguration(profile:aeadID:kdfID:segmentMax:epochLength:)` — `nonce_mode`
    and `snap_id` are derived from the profile and AEAD (§4.10.2 Table 13, Table 9
    defaults), never caller-supplied; `commitment_length` is pinned to `Nh`;
    `generateCEK()` vends fresh CEKs.
  - `startEncryption(cek:globalAssociatedData:)` → `SEALWriter`: generates the
    per-object salt and all nonces internally, meters the §5.9 budgets with hard caps,
    maintains the snapshot accumulator internally (it never crosses the API), writes
    each index exactly once (the RO write-once rule; RW in-place rewrite arrives with
    the Stage-C rewriter), and enforces the §4.11.1 finality shape at `finalize()`.
  - `startDecryption(cek:header:globalAssociatedData:)` → `SEALReader`: the only
    reader constructor, and it verifies the commitment (wrong CEK/parameters/`G` fail
    before any decryption); the header must match the configuration in all but the
    salt. `verifySnapshot` implements SnapVerify plus the finality rule;
    `verifyFinality` is the §4.9.1.2 truncation check (the sole whole-object signal
    under `SEAL-RO-v1`); `decrypt` opens segments in any order.

  BREAKING (pre-release 0.0.x): `PayloadEncryptor`, `BudgetPolicy`, `BudgetEvent`, and
  `BudgetError` are removed from the RAAE core — the writer absorbed the metering, with
  hard caps only (no warn mode) and no counter seeding. Counter persistence for
  _rewriting finalized objects_ ships with the Stage-C rewriter (`SEALUsageState`);
  there is deliberately **no mid-authoring resume** — the salt is writer-internal, so
  an interrupted authoring session restarts under a fresh salt and its partial output
  is unusable (crypto-safe, work lost). `UsageBudget`/`usageBudget()` remain as the
  informational §5.9 surface. README/DocC now lead with the SEAL product.

- [#15](https://github.com/germ-network/swift-raae/pull/15) [`ad7bea0`](https://github.com/germ-network/swift-raae/commit/ad7bea01d344574b06f5b49e5aaa034e6c703a72) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage C of the SEAL engine: the `SEAL-RW-v1` rewriter and the §4.12
  named-instantiation presets.

  - `SEALConfiguration.resumeWriting(cek:header:snapshot:segments:usageState:globalAssociatedData:)`
    → `SEALRewriter`: only constructible for the mutable profile ("an encryptor MUST
    NOT rewrite" under `SEAL-RO-v1`), and the constructor performs the full read-path
    verification — commitment, then SnapVerify + the finality rule over the presented
    set — before recovering the accumulator internally by unmasking the verified
    snapshot (`acc = wrapped_acc XOR mask(n_seg, snapshot_tag)`; the raw accumulator
    never crosses the API in either direction).
  - `rewrite(_:replacing:associatedData:)` is `RewriteSeg` (§4.9.2) as one operation:
    a fresh encryption at the preserved position (index and finality), the O(1)
    `remove/add` accumulator update, and the re-derived snapshot. Stale segment copies
    (a tag no longer in the verified set) are rejected; §5.9 budgets continue from the
    persisted `SEALUsageState` with hard caps, including the §5.9.7.4 per-segment
    hot-rewrite pool in derived mode. Pinned **byte-exact** against the Appendix
    E.17.1 deterministic rewrite (AES-256-GCM-SIV), including the
    same-plaintext-rewrite identity; the random-mode path is exercised over the
    E.16.1 vector state.
  - `SEALUsageState` (§5.9.5 freeze/resume): `SealedObject` and the rewriter both
    expose the counters; hand them back to the next `resumeWriting` so budgets survive
    a freeze. Losing them means the object stays frozen.
  - `SEALScheme` presets from the named-instantiation table (simple / editable /
    memory / disk / compact): each row fixes profile, `segment_max`, `nonce_mode`
    (overriding the per-AEAD default — `SEAL-editable` is random-nonce even for the
    MRAE suite), and epoch length; `SEAL-compact` requires an MRAE AEAD. The spec rows
    also bind a
    serialization layout the engine does not ship, so these are documented as
    parameter presets, not claimable named instantiations.

- [#15](https://github.com/germ-network/swift-raae/pull/15) [`ad7bea0`](https://github.com/germ-network/swift-raae/commit/ad7bea01d344574b06f5b49e5aaa034e6c703a72) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage A of the two-product construction (`Spec/SEAL-ENGINE-PLAN.md`): add the `SEAL`
  library product — the high-level engine that will expose the spec's lifecycle API
  (§3.2–3.3, §4.9) over the granular RAAE core. Stage A ships the profile type
  (`SEALProfile`, pinning the §4.10.2 wire protocol IDs) and the engine caps
  (`SEALLimits.maxSegments = 2^48`, deliberately stricter than the spec's derived-mode
  `2^63` bound for cross-implementation accept/reject symmetry). The configuration,
  writer, and reader land in Stage B.

  BREAKING (pre-release 0.0.x): the pinned-nonce seam
  `Segment.encryptRandom(schedule:position:associatedData:plaintext:nonce:)` and the
  unmetered derived-mode core are now `package`-scoped — reachable by the package's own
  byte-exact KATs and the SEAL engine target, never by consumers. Outside the package,
  random-mode encryption goes through the nonce-generating `PayloadEncryptor` (and the
  SEAL writer once Stage B lands), so a consumer can no longer supply — or reuse — a
  nonce. Decrypt statics and all other core APIs are unchanged.

- [#13](https://github.com/germ-network/swift-raae/pull/13) [`32ada02`](https://github.com/germ-network/swift-raae/commit/32ada02db659aa7e5393d5e251d25b6a36deb09b) Thanks [@germ-mark](https://github.com/germ-mark)! - Spec conformance: derived nonce mode with a non-MRAE AEAD is now permitted under the
  write-once `SEAL-RO-v1` profile, per the draft's §4.5.3.2 ("with a non-MRAE AEAD,
  derived nonce mode MUST be confined to a write-once profile"). The MRAE requirement
  still applies under `SEAL-RW-v1` and any unrecognized protocol ID (strict by default;
  the draft imposes no write-once obligations on custom profiles).

  - `PayloadSchedule.isWriteOnceProfile` reports whether the schedule's protocol ID
    selects the write-once profile.
  - `usageBudget()` gains a write-once branch for the newly legal configuration:
    `perSegmentLog2 = 0` (each segment encrypted exactly once — `PayloadEncryptor`
    now meters the write-once discipline for a single live writer) and
    `perEpochKeyLog2 = epoch_length` (the `2^r` segment indices an epoch key covers),
    replacing the MRAE synthetic-IV birthday math that does not apply to non-MRAE AEADs.
  - New `SEAL-RO-v1` KAT pinning the schedule derivations byte-exact (generated with an
    independent implementation of the draft's labeled-KDF construction, itself verified
    against the Appendix E.1 vector).

### Patch Changes

- [#15](https://github.com/germ-network/swift-raae/pull/15) [`ad7bea0`](https://github.com/germ-network/swift-raae/commit/ad7bea01d344574b06f5b49e5aaa034e6c703a72) Thanks [@germ-mark](https://github.com/germ-mark)! - Bind the §4.6 global associated data `G` into the commitment. The draft (vendored
  2026-07-06 snapshot) derives the commitment as
  `KDF(protocol_id, "commit", [CEK], [...payload_info, G], commitment_length)` — `G` is
  whole-message application context (a name, version, or policy), committed as one
  framed element after `payload_info`, never stored, supplied by the decryptor, with the
  empty default still committed as an empty final frame. Only the commitment binds `G`;
  all other schedule keys are unchanged.

  `PayloadSchedule.init` and `startDecrypt` gain `globalAssociatedData: [UInt8] = []`.
  A wrong (or omitted) `G` fails as `CommitmentError.commitmentMismatch`, exactly like a
  wrong CEK. New `GlobalAADCommitmentTests` pins Appendix E.2 (empty `G` ⇒ the E.1
  commitment; `G = "raae-demo-g"`), and every vendored vector's commitment was re-pinned
  from the snapshot and cross-checked against an independent from-scratch implementation
  of the labeled KDF.

  BREAKING (pre-release 0.0.x): commitments derived by earlier 0.0.x builds (which did
  not frame the `G` element) no longer verify — re-derive and re-store commitments for
  any existing objects. Segment ciphertexts, keys, and snapshots are unaffected.

- [#12](https://github.com/germ-network/swift-raae/pull/12) [`4098752`](https://github.com/germ-network/swift-raae/commit/4098752caec336a152f58fb9537698259ba10ff9) Thanks [@germ-mark](https://github.com/germ-mark)! - Fix a reachable panic (DoS) on the verify-before-decrypt path. `PayloadSchedule.init`
  only lower-bounded the commitment length, so an over-long `publishedCommitment` — which
  `startDecrypt(...)` derives `commitmentLength` from, and which is untrusted on the decrypt
  path — would trap in `Bytes.uint16` (length > 0xFFFF) or HKDF `expand` (length > 255·Nh)
  during commitment derivation, _before_ the §4.6 verification ran. A single malformed
  commitment field could abort any decryptor with no key knowledge.

  `init` now upper-bounds the commitment length at `min(255·Nh, 0xFFFE)` (the most the KDF
  can emit / the framing can encode; a commitment never needs to exceed `Nh`) and throws the
  new `ScheduleError.commitmentTooLong(_:)` instead of aborting the process.

- [#14](https://github.com/germ-network/swift-raae/pull/14) [`1503bcb`](https://github.com/germ-network/swift-raae/commit/1503bcb48c5c3eb8023d37d3f9f5f4e978e1e1c2) Thanks [@germ-mark](https://github.com/germ-mark)! - Document the security meaning of the commitment-length floor. The §4.6 minimum of 16
  octets bounds the key-committing property at ~2^64 collision resistance (birthday on
  the truncated output) against multi-key / invisible-salamander-style adversaries.
  `minCommitmentLength` and the `PayloadSchedule.init` `commitmentLength` parameter now
  say so explicitly and recommend keeping the default full-`Nh` commitment; the floor
  exists for interop, not as a target. Documentation only — no behavior change.

- [#14](https://github.com/germ-network/swift-raae/pull/14) [`1503bcb`](https://github.com/germ-network/swift-raae/commit/1503bcb48c5c3eb8023d37d3f9f5f4e978e1e1c2) Thanks [@germ-mark](https://github.com/germ-mark)! - Reject derived-mode segment indices ≥ 2^63 instead of silently truncating. The derived
  nonce is `nonce_base XOR ((i<<1)|is_final)` (§4.5.3), and Swift's `<<` discards the
  shifted-out top bit, so an index ≥ 2^63 produced the same nonce as `index − 2^63`. Not
  exploitable as shipped — indices 2^63 apart always fall in different epochs for
  `epoch_length ≤ 63` and therefore use different segment keys — but the draft's
  nonce-injectivity assumption should not rest on epoch geometry. `Segment.derivedNonce`
  (and the derived encrypt/decrypt paths through it) now throw the new
  `SegmentError.indexTooLargeForDerivedMode(_:)` for indices ≥ 2^63; the largest legal
  index `2^63 − 1` still derives the exact spec value.

- [#13](https://github.com/germ-network/swift-raae/pull/13) [`32ada02`](https://github.com/germ-network/swift-raae/commit/32ada02db659aa7e5393d5e251d25b6a36deb09b) Thanks [@germ-mark](https://github.com/germ-mark)! - Resync the pinned draft snapshot to 2026-07-06 and fix the vector appendix
  numbering. The draft inserted new Appendix E vector groups, renumbering the
  vendored ones (E.3→E.5, E.7→E.9, E.14.1→E.16.1, E.15.1→E.17.1, negative
  E.17.1→E.20.1; E.1 unchanged). Every vendored byte value was re-verified against
  the new snapshot — values are unchanged, so this is a numbering/documentation
  sync only: vector files, test names, `RAAE.targetedDraft`, and docs now use the
  2026-07-06 numbering (mapping table in `Spec/SOURCE.md`).

- [#15](https://github.com/germ-network/swift-raae/pull/15) [`ad7bea0`](https://github.com/germ-network/swift-raae/commit/ad7bea01d344574b06f5b49e5aaa034e6c703a72) Thanks [@germ-mark](https://github.com/germ-mark)! - Drop the engine's `2^48` segment-index cap; enforce exactly the spec's bounds. The
  cap was an ecosystem convention borrowed from other implementations, not a spec
  requirement — and it was applied unevenly (writer/reader checked it; the
  snapshot-verify and rewrite paths did not), recreating the very accept/reject
  asymmetry it exists to prevent. The engine now enforces only the spec: the §4.5.3.2
  derived-mode MUST (`index < 2^63`) propagates from the core through every engine
  path, and random mode is architecturally unbounded. `SEALLimits` and
  `SEALError.segmentIndexExceedsCap` are removed; the `2^48` convention is recorded in
  `Spec/SEAL-ENGINE-PLAN.md` §2.4 for reconsideration only if cross-implementation
  interop demands it (and then on every index-accepting path at once).

- [#14](https://github.com/germ-network/swift-raae/pull/14) [`1503bcb`](https://github.com/germ-network/swift-raae/commit/1503bcb48c5c3eb8023d37d3f9f5f4e978e1e1c2) Thanks [@germ-mark](https://github.com/germ-mark)! - Document the host contract the engine cannot enforce. New "Host obligations" section
  on the DocC landing page, with matching notes on the relevant symbols:

  - `PayloadInfo.salt`: must be unique per object under a CEK — shared `(CEK,
payload_info)` means a shared key schedule, making segments (or whole objects)
    mutually substitutable with valid commitments and snapshots.
  - `MaskedMultisetHash.verify`: SnapVerify proves set integrity, not recency — a
    complete old `(segments, snapshot)` pair replays; freshness/rollback binding is the
    host's job.
  - `MaskedMultisetHash.accumulator`/`rewrittenAccumulator`: the raw accumulator is
    unmasked internal state kept for O(1) rewrites — publish only `snapshotValue`.

  Also updates the README/DocC usage examples to the metered `PayloadEncryptor` path
  (the sanctioned encrypt path since it owns nonce generation and budget tracking), and
  fixes a stale `startDecrypt` DocC link that predated the `expectedCommitmentLength`
  parameter.

- [#14](https://github.com/germ-network/swift-raae/pull/14) [`1503bcb`](https://github.com/germ-network/swift-raae/commit/1503bcb48c5c3eb8023d37d3f9f5f4e978e1e1c2) Thanks [@germ-mark](https://github.com/germ-mark)! - `PayloadEncryptor.encryptRandom` now generates its nonce internally and returns it,
  instead of accepting a caller-supplied one. The §5.9.7.1 budget the encryptor meters
  assumes every encryption uses a fresh uniformly random nonce — a caller reusing a nonce
  silently voided the metered collision bound without the meter noticing. Callers that
  must pin a nonce (test vectors, interop reproduction) use the unmetered
  `Segment.encryptRandom`, which keeps its nonce parameter.

  BREAKING (pre-release 0.0.x): the `nonce:` parameter is removed from
  `PayloadEncryptor.encryptRandom`; the returned tuple still carries the nonce to store
  alongside the segment.

- [#14](https://github.com/germ-network/swift-raae/pull/14) [`1503bcb`](https://github.com/germ-network/swift-raae/commit/1503bcb48c5c3eb8023d37d3f9f5f4e978e1e1c2) Thanks [@germ-mark](https://github.com/germ-mark)! - Enforce `nonce_mode` consistency on every segment path. `nonce_mode` is committed into
  the key schedule (§4.4), but `Segment.encryptRandom`/`decryptRandom` accepted a
  derived-mode schedule (the reverse direction only failed incidentally, via the missing
  `nonce_base`), letting a host emit or consume segments that contradict the object's
  committed `payload_info`. All four `Segment` paths now check the schedule's mode first
  and throw the new `SegmentError.nonceModeMismatch(scheduleMode:)`; the
  `PayloadEncryptor` paths inherit the guard. `missingNonceBase` remains as a defensive
  error but is no longer reachable through the public API.

- [#15](https://github.com/germ-network/swift-raae/pull/15) [`ad7bea0`](https://github.com/germ-network/swift-raae/commit/ad7bea01d344574b06f5b49e5aaa034e6c703a72) Thanks [@germ-mark](https://github.com/germ-mark)! - Enforce the §4.10.2 Table-13 profile tuples in `PayloadSchedule.init`. The vendored
  spec snapshot pins each named profile to specific `(nonce_mode, snap_id)` tuples —
  SEAL-RW-v1 requires `snap_id 0x0001` (the masked multiset hash, so every rewritable
  object carries whole-object integrity) with a random nonce or an MRAE derived nonce;
  SEAL-RO-v1 requires derived nonce + `snap_id 0x0000` (no snapshot authenticator runs;
  the finality bit is the truncation signal) — and "a decryptor MUST reject any object
  whose tuple is not" valid. The core accepted invalid pairings (RO + 0x0001,
  RW + 0x0000); it now throws the new
  `ScheduleError.invalidProfileTuple(nonceMode:snapID:)`. Unknown protocol IDs remain
  tuple-unconstrained (custom profiles carry their own rules) but keep the strict MRAE
  gate for derived mode.

  BREAKING (pre-release 0.0.x): schedules with Table-13-invalid tuples no longer
  construct. The SEAL-RO-v1 KAT was regenerated for the pinned tuple (snap_id 0x0000);
  it is now a self-generated regression pin — the KDF construction itself remains
  independently verified via the Appendix E vectors.

- [#9](https://github.com/germ-network/swift-raae/pull/9) [`fa4e858`](https://github.com/germ-network/swift-raae/commit/fa4e858337ebb6e80eb723d9cf916af4b16760a3) Thanks [@germ-mark](https://github.com/germ-mark)! - Security hardening from the self-review:

  - H1: segment-AAD framing now uses the message KDF's real `LH`, so associated data
    larger than 65534 octets is bound distinctly (previously distinct large `A_i` collided).
  - H2: `PayloadSchedule.init` rejects derived nonce mode with a non-MRAE AEAD
    (`AEAD.isMRAE`); a rewrite would otherwise reuse a segment's fixed nonce. Only
    AES-256-GCM-SIV is permitted for derived mode today.
  - M1: the CEK is validated to be exactly 32 octets.

- [#14](https://github.com/germ-network/swift-raae/pull/14) [`1503bcb`](https://github.com/germ-network/swift-raae/commit/1503bcb48c5c3eb8023d37d3f9f5f4e978e1e1c2) Thanks [@germ-mark](https://github.com/germ-mark)! - Enforce `segment_max` (§4.4) on every segment path. `segment_max` was committed into
  the key schedule and used to compute the §5.9.7.4 per-segment usage budget
  (`perSegmentLog2 = birthday − log2 L`, with `L` the blocks per `segment_max`-sized
  segment), but no encrypt or decrypt path actually checked segment length — a host
  encrypting oversized segments got a data-volume bound that was quietly too generous
  while appearing metered.

  `Segment.encryptRandom`/`encryptDerived` now reject plaintexts longer than
  `segment_max`, and `decryptRandom`/`decryptDerived` reject a `ct||tag` whose implied
  plaintext length (`len − Nt`) exceeds it — before any AEAD work — with the new
  `Segment.SegmentError.exceedsSegmentMax(length:segmentMax:)`. `PayloadEncryptor`
  inherits the checks by delegation. Segments up to and including `segment_max` octets
  are unaffected.

- [#14](https://github.com/germ-network/swift-raae/pull/14) [`1503bcb`](https://github.com/germ-network/swift-raae/commit/1503bcb48c5c3eb8023d37d3f9f5f4e978e1e1c2) Thanks [@germ-mark](https://github.com/germ-mark)! - Reject unknown `snap_id` values in `PayloadSchedule.init`. Unknown `aead_id`/`kdf_id`
  were already rejected via the suite registry, but any `snap_id` passed validation and
  was committed into the key schedule — binding a parameter this build cannot honor.
  `init` now throws the new `ScheduleError.unsupportedSnapID(_:)` for anything other than
  the Table-9 code points, exposed as the new `SnapID` constants (`SnapID.none = 0x0000`,
  `SnapID.maskedMultisetHash = 0x0001`) with the registry predicate
  `SuiteRegistry.isKnownSnapID(_:)`.

- [#14](https://github.com/germ-network/swift-raae/pull/14) [`1503bcb`](https://github.com/germ-network/swift-raae/commit/1503bcb48c5c3eb8023d37d3f9f5f4e978e1e1c2) Thanks [@germ-mark](https://github.com/germ-mark)! - Close the unmetered encrypt path for the write-once non-MRAE pairing. §4.5.3.2
  licenses derived nonce mode with a non-MRAE AEAD only under a one-encryption-per-
  segment discipline, but `Segment.encryptDerived` — an unmetered static, and the API the
  README example pattern reaches for — would happily encrypt the same position twice on a
  `SEAL-RO-v1` AES-GCM/ChaCha20-Poly1305 schedule: fixed-nonce reuse, i.e. keystream
  reuse and GHASH key recovery. Two changes:

  - `Segment.encryptDerived` now refuses write-once non-MRAE schedules with the new
    `SegmentError.writeOnceRequiresMeteredEncryptor`, steering callers to
    `PayloadEncryptor.encryptDerived` (which delegates to an internal unmetered core
    after charging the budget). Decryption is unaffected — it carries no nonce-reuse
    hazard. MRAE (AES-256-GCM-SIV) and mutable-profile schedules are unchanged.
  - In that configuration `PayloadEncryptor`'s per-segment cap (one encryption) now
    hard-stops under **both** policies: exceeding it is nonce reuse, not a statistical
    budget, so `.warn` no longer lets the rewrite through. `onBudgetEvent` still fires
    and counters do not advance past the refused encryption.

  Cross-process/multi-writer discipline (seeding counters via `persistableState`)
  remains the host's obligation.

## 0.0.1

### Patch Changes

- [#2](https://github.com/germ-network/swift-raae/pull/2) [`141fb99`](https://github.com/germ-network/swift-raae/commit/141fb99f1f1ef9627e0a9b4d3457395a9e8645dd) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage 1: primitive abstraction layer and KDF framing. Adds pluggable `AEAD` and
  `KeyDerivation` protocols with swift-crypto backends (AES-256-GCM, ChaCha20-Poly1305,
  HKDF-SHA-256/512), the length-prefixed `frame`/`encode` KDF framing (§4.3), the
  `KDF(protocol_id, label, ikm, info, L)` two-step construction, and the suite registry
  mapping the draft's `aead_id`/`kdf_id` (Tables 7–8). No public SEAL API yet.

- [#4](https://github.com/germ-network/swift-raae/pull/4) [`4dfb8ee`](https://github.com/germ-network/swift-raae/commit/4dfb8ee1824deaea64603e0bb17b4ed7b557e795) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage 2a: payload schedule, commitment, and single-segment (random nonce). Adds
  `PayloadInfo` (wire format + validation), `PayloadSchedule` (commitment, payload_key,
  acc_key, nonce_base, and epoch-based `segment_key`), and the random-mode segment AAD +
  encrypt/decrypt path. Verified byte-exact against the draft's Appendix E.1 vector
  (commitment, payload_key, acc_key, segment_aad, and ciphertext).

- [#5](https://github.com/germ-network/swift-raae/pull/5) [`e6c030b`](https://github.com/germ-network/swift-raae/commit/e6c030b667fe1b4ad4f3d947fe34df8d1ff68869) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage 2b: derived nonce mode and multi-segment. Adds the derived-nonce construction
  (`nonce_base XOR ((i<<1)|is_final)`) with its empty-AAD rule, multi-segment
  encrypt/decrypt verified in arbitrary order, and the AES-128-GCM / HKDF-SHA-384 suite
  entries. Corrects two AEAD/KDF code points to their IANA values (ChaCha20-Poly1305 =
  0x001D, HKDF-SHA-512 = 0x0003) — caught by the E.3 vector. New byte-exact vectors: E.3
  (ChaCha20) and E.7 (two-segment).

- [#6](https://github.com/germ-network/swift-raae/pull/6) [`ad786be`](https://github.com/germ-network/swift-raae/commit/ad786bef294b962ce974599b676dc78ce4c04cfc) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage 3: masked multiset hash snapshot authenticator and mutable interface. Adds
  contribution/accumulator/snapshot-tag/mask derivation, the published snapshot value,
  O(1) rewrite accumulator updates, and constant-time SnapVerify. Verified byte-exact
  against Appendix E.1 (n=1), E.7 (n=2), the E.14.1 rewrite, and the E.17.1 negative
  SnapVerify vector.

- [#7](https://github.com/germ-network/swift-raae/pull/7) [`9062ea9`](https://github.com/germ-network/swift-raae/commit/9062ea96fb6b36884636fdaafda0541297dea040) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage 4: AES-256-GCM-SIV (the MRAE suite for derived-nonce rewrites) via swift-crypto's
  \_CryptoExtras, verified byte-exact against Appendix E.15.1 (derived nonces, deterministic
  re-encryption, same-nonce rewrite). Feasibility spike (Spec/STAGE4-FEASIBILITY.md)
  documents cutting AEGIS (needs libsodium/AES-NI) and deferring TurboSHAKE (hand-rolled
  Keccak) from v1.

- [#8](https://github.com/germ-network/swift-raae/pull/8) [`d480f05`](https://github.com/germ-network/swift-raae/commit/d480f05e71e338e567de7443e59cd85bb5418a0b) Thanks [@germ-mark](https://github.com/germ-mark)! - Stage 5: expose the verified SEAL engine as public API (PayloadInfo, PayloadSchedule,
  Segment, MaskedMultisetHash, ConstantTime, SuiteRegistry, AEAD/KeyDerivation protocols,
  ProtocolID) with DocC and an end-to-end public-surface test. The ergonomic whole-message
  facade is deferred. First pre-release: 0.0.1.
