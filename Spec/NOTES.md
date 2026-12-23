# Normative transcription and implementation notes

Transcribed from the vendored texts (see `SOURCE.md`): **raae-04** is
draft-sullivan-cfrg-raae-04 and **c-01** is draft-sullivan-seal-concrete-01. Every
section and table number below names its draft. draft-02 appears only where the
`SEALDraft02` path depends on it. **The vendored texts are the authority for the code;
these notes are a reading aid**, and a disagreement between the two is a defect in the
notes.

## Notation and framing (raae-04 §2.2, §4.3)

- `Nk`, `Nn`, `Nt`: AEAD key, nonce and tag sizes in octets. `Nh`: the KDF's output
  size. `uint8/16/32/64(n)`: big-endian fixed-width encodings.
- `frame(x)` is `uint16(len(x)) || x` up to `0xFFFE` octets, and
  `uint16(0xFFFF) || LH(x)` beyond. `encode(x1, …, xn)` concatenates the frames.
- `LH(x)` runs the suite's native primitive directly, under label `"raAE-LP-v1"`:
  two-step `Extract("raAE-LP-v1", x)`, one-step `XOF("raAE-LP-v1" || x, Nh)`. Framing is
  therefore parameterized by the KDF; `encode` takes `LH` as a closure.
- `KDF(protocol_id, label, ikm, info, L)`, two-step form (raae-04 §4.3.1):

  ```
  extract_input = encode(protocol_id, label, ...ikm)
  prk           = Extract(salt=protocol_id, ikm=extract_input)
  expand_info   = encode(protocol_id, label, ...info, uint16(L))
  return          Expand(prk, expand_info, L)
  ```

  `...x` spreads each element as its own `encode` argument. A derivation with no info
  uses the empty sequence, not one empty element. The one-step form (raae-04 §4.3.2)
  is not implemented.

## Labels

| Role | Label | Source |
|------|-------|--------|
| Commitment | `"commit"` | raae-04 Table 4 |
| Payload key | `"payload_key"` | raae-04 Table 4 |
| Snapshot authenticator key | `"snap_key"` | raae-04 Table 4 |
| Nonce base | `"nonce_base"` | raae-04 Table 4 |
| Epoch key | `"epoch_key"` | raae-04 Table 4 |
| MMH contribution | `"acc_contrib"` | c-01 §5.1 |
| MMH keyed snapshot | `"snap_acc"` | c-01 §5.1 |
| MMH accumulator mask | `"acc_mask"` | c-01 §5.1 |
| Epoch digest tree head | `"snap_epoch"` | c-01 §5.3 |
| Epoch digest tree snapshot | `"snap_epoch_root"` | c-01 §5.3 |
| Segment AAD (`aad_label`) | `"SEAL-DATA"` | c-01 §3.1 |
| Over-large-field digest | `"raAE-LP-v1"` | raae-04 §4.3 |

Protocol IDs (c-01 §3.2, Table 5): `"SEAL-RO-v1"`, `"SEAL-RW-v1"`, and `"SEAL-AO-v1"`,
which this package rejects (`ScheduleError.unsupportedProtocolID`).

draft-02 used `"acc_key"` for the snapshot key and `"snapshot_tag"` / `"snapshot_mask"`
for the masked multiset hash. Under `snap_id 0x0000` the snapshot key is never used, so
the legacy `SEAL-simple` path needs none of them.

## Suite registry (c-01 §3.1)

- AEAD (c-01 Table 1, IANA code points, not sequential): `0x0001` AES-128-GCM,
  `0x0002` AES-256-GCM, `0x001D` ChaCha20-Poly1305, `0x001F` AES-256-GCM-SIV (the one
  MRAE AEAD). AEGIS-256 `0x0021` and AEGIS-256X2 `0x0024` are not implemented. For
  every AEAD implemented, `C_i = ct_i || tag_i` with the tag in the final `Nt` octets
  (raae-04 §4.8.1).
- KDF (c-01 Table 2): `0x0001` HKDF-SHA-256 (Nh 32), `0x0002` HKDF-SHA-384 (Nh 48),
  `0x0003` HKDF-SHA-512 (Nh 64). TurboSHAKE-256 `0x0013` is not implemented.
- `snap_id` (c-01 Table 3): `0x0000` none, `0x0001` masked multiset hash, `0x0003` epoch
  digest tree. The digest transcript `0x0002` is not implemented and is rejected as
  `unsupportedSnapID`, like an unknown `aead_id` or `kdf_id`.
- `nonce_mode` (c-01 Table 4): `0x00` random, `0x01` derived.
- `segment_max`: raae-04 §4.2.1 allows any power of two of at least 4096; c-01 §3.1
  supports 16384 and 65536. The core takes the first rule and the envelope the second.

## Profiles (c-01 §3.2, Table 5)

| protocol_id | nonce_mode | snap_id | mutability |
|-------------|------------|---------|------------|
| `SEAL-RW-v1` | random or derived | any but null | rewrite/extend/truncate |
| `SEAL-AO-v1` | derived | any | append-only |
| `SEAL-RO-v1` | derived | any | write-once |

- "An encryptor MUST set payload_info to a (nonce_mode, snap_id, segment_commitment)
  tuple that is valid for its protocol_id, and a decryptor MUST reject any object
  whose tuple is not." A derived nonce under `SEAL-RW-v1` requires an MRAE AEAD.
- **Core** (`PayloadSchedule.init`): `SEAL-RW-v1` requires `snap_id 0x0001`;
  `SEAL-RO-v1` requires derived mode and admits every implemented `snap_id`;
  `SEAL-AO-v1` is refused. The epoch digest tree is implemented for derived nonces and
  write-once objects, so `0x0003` under `SEAL-RW-v1` or a custom protocol ID is refused as
  `invalidProfileTuple`, although Table 5 allows it under `SEAL-RW-v1`. Otherwise unknown
  protocol IDs are tuple-unconstrained (custom profiles carry their own rules) but keep
  the strict MRAE gate for derived mode.
- **Engine** (`SEALConfiguration`): `SEAL-RO-v1` uses derived mode and `snap_id
  0x0000`; `SEAL-RW-v1` uses `0x0001`, and derived mode exactly when the AEAD is MRAE.
  `SEALAttachment` is `SEAL-RO-v1` with `0x0003`.
- Write-once is normative: "an encryptor under SEAL-RO-v1 MUST NOT rewrite a segment
  once it has been written" (c-01 §3.2). `resumeWriting` refuses `SEAL-RO-v1`.

## Named instantiations (c-01 §7, Table 10)

Each row fixes profile, `segment_max`, `nonce_mode`, epoch length, `snap_id` and
layout; the cipher suite stays caller-chosen, as in `SEAL-simple(aead_id, kdf_id)`.
Every row uses `commitment_length = Nh` and a fresh 32-octet salt per object.

| id | Name | Profile | segment_max | nonce_mode | epoch | snap_id | layout | here |
|----|------|---------|-------------|------------|-------|---------|--------|--------------|
| 0x0001 | SEAL-simple | RO | 65536 | derived | 32 | 0x0000 | linear | `SEALScheme.simple` |
| 0x0002 | SEAL-attachment | RO | 65536 | derived | 10 | 0x0003 | aligned | `SEALAttachment` |
| 0x0003 | SEAL-attachment-small | RO | 65536 | derived | 10 | 0x0002 | aligned | — |
| 0x0004 | SEAL-editable | RW | 65536 | random | 16 | 0x0001 | linear | `SEALScheme.editable` |
| 0x0005 | SEAL-memory | RW | 16384 | random | 16 | 0x0001 | aligned | `SEALScheme.memory` |
| 0x0006 | SEAL-disk | RW | 16384 | random | 16 | 0x0001 | split | `SEALScheme.disk` |
| 0x0007 | SEAL-compact | RW | 16384 | derived | 16 | 0x0001 | aligned | `SEALScheme.compact` |
| 0x0008 | SEAL-log | AO | 16384 | derived | 16 | 0x0000 | append-log | — |

- "A row's epoch_length is a choice, so the cipher suite's default epoch_length …
  does not apply to a named instantiation" (c-01 §7): the row's value stands under a
  256-bit-nonce suite too. draft-02 instead forced `epoch_length 63` there; that
  override is gone.
- `SEAL-compact` requires an MRAE AEAD. `SEAL-attachment` is a type of its own rather
  than a `SEALScheme` case, because its reader checks each segment against a reference
  the caller supplies. `SEAL-attachment-small` and `SEAL-log` need the digest transcript
  and the append-only profile, which are not implemented.
- `.simple` and `SEALAttachment` ship with their layouts, so they are complete
  instantiations; the other cases are parameter sets.

## Reduced immutable linear layout (c-01 §4.1, §4.5)

```
object = salt(32) || commitment(commitment_length) || (ct_0||tag_0) || ... || (ct_{n-1}||tag_{n-1})
```

c-01 §4.5: under a derived-nonce profile "Np = 0 and no nonce is stored", and under a
null snapshot "the keyed snapshot drops (Na = 0)", so the linear layout "reduces to the
salt, the commitment, and the per-segment ciphertext and tags".

- **Nothing else is on the wire**: no magic number, version, segment count, length
  prefix, `is_final` octet or `payload_info`. The reader's parameters come from
  application context (`SEALConfiguration`), and the commitment catches a mismatch.
- **Boundaries rest on a MUST** of c-01 §4.1: "a linear layout that is to be read as a
  stream MUST keep every non-final segment at the full segment_max, leaving only the
  final segment short." With stride `B = segment_max + Nt` over the post-header
  remainder `R = k·B + r`: `r = 0` gives `k` segments (the final one full-length),
  `0 < r < Nt` is malformed, and otherwise there are `k + 1`.
- **`is_final` is bound in the derived nonce**, never stored, so the last segment's
  finality is proven only by decrypting it under `is_final = 1`. Under a null snapshot
  that is the whole truncation defense (c-01 §3.2; raae-04 §4.9.1.2).
- **No empty object.** raae-04 §4.7.4: a profile with no snapshot authenticator "MUST
  NOT produce the empty object (n_seg = 0)", and §4.9.1.2: "Without a snapshot
  authenticator a valid object has at least one segment, so a decryptor MUST reject
  one with none." `seal` writes at least one (possibly empty) final segment, a
  zero-segment object is rejected on read (`emptyImmutableObject`), and the writer
  refuses to finalize one. Prefix parsing still accepts a header with no segments yet,
  since a partial download claims nothing.
- Pinned byte-exact by the D.23 `SEAL-simple` vector (92 = 32 + 32 + 12 + 16 octets),
  and under the draft-02 schedule by F.23 and the two legacy golden objects.
- No linear layout with a snapshot is serialized. Under `SEAL-RW-v1` the engine hands the
  host a `SEALSnapshot`; c-01 §4.1 places the keyed snapshot and then the aux region
  (`wrapped_acc` for the masked multiset hash) after the commitment.

## payload_info and the payload schedule (raae-04 §4.4.1, §4.5.1)

```
payload_info = [aead_id(u16), segment_max(u32), kdf_id(u16), snap_id(u16),
                segment_commitment(u8), nonce_mode(u8), epoch_length(u8), salt(32)]

commitment  = KDF(protocol_id, "commit",      [CEK], [...payload_info, G], commitment_length)
payload_key = KDF(protocol_id, "payload_key", [CEK], payload_info, Nk)
snap_key    = KDF(protocol_id, "snap_key",    [CEK], payload_info, Nh)
nonce_base  = KDF(protocol_id, "nonce_base",  [CEK], payload_info, Nn)   ; derived mode only
```

- Each element is framed individually; `wireBytes` is their unframed concatenation,
  45 octets.
- `segment_commitment` is `0x00` "when the leaf does not bind the segment's content".
  `PayloadInfo` derives it from `snap_id`: `0x01` with the epoch digest tree and `0x00`
  otherwise, so "a linear authenticator with the ciphertext digest set" (c-01 §3.2), an
  invalid tuple, cannot be expressed. raae-04 §4.4.1 calls the element "a choice
  independent of snap_id", and the tree without the digest is not supported here.
- `epoch_length` MUST be below 64 on encode and decode (raae-04 §4.4.1). The CEK and
  salt are 32 octets (raae-04 §4.2.4).
- **G** (raae-04 §4.5.1, §4.6): only the commitment binds the global associated data,
  as one framed element after `payload_info`; the empty default is still one
  (zero-length) element. It is never stored, and a wrong `G` fails the commitment
  like a wrong CEK.
- **Commitment** (raae-04 §4.6): a reader MUST verify it before decrypting any segment
  and MUST treat a mismatch as an authentication failure. `commitment_length` is at
  least 16 and defaults to `Nh` (raae-04 §4.2.3); at 16 octets collision search costs
  about 2^64 (raae-04 Appendix C.4), so the engine always uses `Nh`.
- **Legacy encoding.** Under the package-only `WireRevision.draft02SealSimple`, the
  list omits `segment_commitment` (draft-02 §4.4.1 has seven elements), giving 44
  octets. It is valid only for the shipped `SEAL-simple` row. After `snap_id` the two
  encodings frame elements of lengths 1, 1, 32 against 1, 1, 1, 32, so no object derives
  the same keys under both.

### Epoch keys, nonces and segment AAD

- `segment_key(i) = KDF(protocol_id, "epoch_key", [payload_key], [uint64(i >> r)], Nk)`
  at every `epoch_length`, including 0 (raae-04 §4.5.2).
- Derived nonce (raae-04 §4.5.3.2): `nonce(i) = nonce_base[0:Nn-8] ||
  (nonce_base[Nn-8:Nn] XOR uint64((i << 1) | is_final))`, so `Nn ≥ 8` and `i < 2^63`.
  That index bound is the only one enforced, in the core; random mode has no
  architectural index limit. Some other implementations cap indices at 2^48 as a
  cross-implementation convention; this one does not (see `SEAL-ENGINE-PLAN.md` §2.4,
  a historical design note).
- Segment AAD (raae-04 §4.4.2, Table 3): random mode `encode(aad_label, uint64(i),
  uint8(is_final)[, A_i])`, with `A_i` appended only when non-empty; derived mode `""`
  when `A_i` is empty, else `encode(aad_label, A_i)`.
- EncryptSegment / DecryptSegment (raae-04 §4.8): `AEAD.Encrypt(segment_key(i),
  nonce(i), segment_aad(i, is_final, A_i), P_i)`, split into `ct_i || tag_i`.

## Masked multiset hash (c-01 §5.1)

```
contrib(i)            = KDF(protocol_id, "acc_contrib", [snap_key], [uint64(i), tag_i], Nh)
acc                   = contrib(0) XOR ... XOR contrib(n_seg-1)        ; 0^Nh when empty
snapshot(n_seg, acc)  = KDF(protocol_id, "snap_acc",    [snap_key], [uint64(n_seg), acc], Nh)
acc_mask(n_seg, snap) = KDF(protocol_id, "acc_mask",    [snap_key], [uint64(n_seg), snap], Nh)
wrapped_acc           = acc XOR acc_mask(n_seg, snapshot)
```

- The keyed snapshot is `Nh` octets (`Na = Nh`). `wrapped_acc` is not part of it:
  "SnapVerify never reads wrapped_acc". It is the authenticator's aux region, stored
  so a writer can rewrite one segment without re-reading every tag. The engine
  publishes both as `SEALSnapshot`.
- `verify` recomputes `acc` from the present tags and compares `snapshot(n_seg, acc)`
  in constant time. Its caller "MUST already have checked that the present indices are
  exactly 0..n_seg-1, each once" (seal-concrete-01 §5.1, in the verify pseudocode;
  raae-04 §4.7.1 step 2 is the SnapVerify step that does so); `MaskedMultisetHash.verify`
  does that check itself and fails any other set.
- "An implementation MUST NOT surface the recomputed accumulator, any contribution
  value, or any value derived from them", and a writer likewise "MUST NOT surface any
  unmasked accumulator it holds … or any contribution value". So the public surface is
  `init(schedule:)`, `outputSize` and `verify`; producing a snapshot is the engine's
  job. Through `RAAE` a host can verify a snapshot but not produce one.
- Rewrite is O(1): `acc' = acc XOR contrib(i, old_tag) XOR contrib(i, new_tag)` with
  `n_seg` unchanged.
- `recover_acc` (unmasking `wrapped_acc` against a verified snapshot) is not
  implemented. `resumeWriting` runs SnapVerify over the presented tags and then
  recomputes `acc` from those same tags, which c-01 §5.1 allows as the alternative to
  unmasking ("the writer can instead recompute acc from every stored tag"); it uses
  that `acc` only because the snapshot over it just matched.
- An empty set is a valid masked-multiset-hash object ("An object with n_seg = 0 is a
  valid empty object").

## Epoch digest tree (c-01 §5.3)

```
leaf(i)  = LH(ct_i) || tag_i || uint64((i << 1) | is_final)       ; raae-04 §4.7.2, derived mode, A_i empty
d_e      = KDF(protocol_id, "snap_epoch",      [snap_key],
               [...payload_info, commitment, uint64(m_e),   LH(encode(leaves of epoch e))], Nh)
snapshot = KDF(protocol_id, "snap_epoch_root", [snap_key],
               [...payload_info, commitment, uint64(n_seg), LH(d_0 || ... || d_{n_ep-1})], Nh)
```

- An epoch is `2^r` consecutive segments with `r = epoch_length`, and `m_e` counts the
  leaves it holds: "Only the final epoch may be short." The leaves are framed; the heads
  are fixed length and are not.
- The ordering is strict, and the leaf carries `LH(ct_i)`, so against a fixed snapshot
  even a CEK holder needs a second preimage to change a segment (c-01 §6.3). That holds
  only while the snapshot itself is authenticated outside the object.
- Not implemented: the public snapshot, intermediate snapshots (c-01 §5.3.1), updates
  after a rewrite, random nonces and per-segment `A_i`.

## Aligned layout of `SEAL-attachment` (c-01 §4.2, §4.5)

```
object = header || leading slot || segments
header = salt(32) || commitment(Nh) || snapshot(Nh) || d_0 ... d_{n_ep-1} || (LH(ct_i) || tag_i) for each i
```

- The header is `32 + 2·Nh + n_ep·Nh + (Nh + Nt)·n_seg` octets (c-01 §4.5). There is no
  prefix ahead of it.
- **The leading slot.** c-01 §4.2 allows two forms, "chosen before writing": the first
  segment fills the slot, or zeros do. The draft does not fix the choice, and a reader
  has to make the same one, since nothing on the wire records it.
  Here the first segment fills the slot, with the fewest segments such that none is
  empty (an empty plaintext is one empty segment). A lone segment shorter than the slot
  ends the object there, short of the boundary; c-01 §4.2's unpadded form has the first
  segment end on it, so that case is this package's reading and neither of the draft's
  forms. Where no count allows a filled slot, the slot is zero-padded to the next
  boundary, with `ceil(length / segment_max)` segments. That happens because the header
  grows with the count: with the row's parameters at `Nh = 32`, first for lengths
  89,129,009 to 89,259,984.
- **Padding is not checked.** The reader never sees it. A protocol that needs every octet
  of the object fixed carries a digest of the whole object.
- **The reader recomputes the heads** from every entry, once, which c-01 §5.3 permits:
  "an implementation MAY recompute them rather than rely on the stored ones, at the cost
  of reading every entry". The entries are 48 octets per 64 KiB at `Nh = 32` and precede
  all ciphertext. It then opens a segment from that segment's ciphertext alone. The
  stored heads and the object's own copy of the reference are still compared, so an
  object that a reader relying on them would refuse is refused here too.
- **The reference** is the object's first `32 + 2·Nh` octets, returned apart from the
  object. The reader takes the salt, commitment and snapshot from the caller's copy.

## Segment sets

- The reader's `verifyFinality`, the core `verify` and the writer's `finalize` all
  require indices exactly `0..n_seg-1`, each once, with the single final segment last.
  A set like `{0, 2 (final)}` is incomplete.
- An empty set passes only where a snapshot binds the count (`SEAL-RW-v1`); without one
  it is rejected (raae-04 §4.9.1.2, quoted above).

## Usage limits (raae-04 §5.8)

- "Applications MUST track segment encryptions per key, and for a derived-nonce MRAE
  AEAD the accounted blocks of Section 5.8.7.4, and freeze the object before a per-key,
  per-object, or aggregate budget is exceeded" (raae-04 §5.8.5). The SEAL writer and
  rewriter meter with hard caps (no warn mode); `SEALUsageState` carries the counters
  across a freeze, and a host driving the core directly owns the accounting.
- **Random nonce mode:** `2^((8·Nn + 1 − 32)/2)` encryptions per epoch key (raae-04
  §5.8.7.1), 2^32 at `Nn = 12`, which also meets AES-GCM's own 2^32 cap (raae-04
  §5.8.1).
- **Derived mode, non-MRAE AEAD:** only reachable under the write-once profile, where
  each index is encrypted once; the per-key figure is the `2^r` indices an epoch key
  covers.
- **Derived mode, MRAE AEAD (AES-256-GCM-SIV, `SEAL-compact` and RO with GCM-SIV):**
  "freezes the object before the term exceeds 2^96": `C · L_obj · B_obj ≤ 2^(128−A)`
  with `C = 102` for POLYVAL (raae-04 §5.8.7.4). `L_obj` is the accounted blocks of
  every encryption under the object and `B_obj` the largest total at one (epoch key,
  nonce) pair. Each segment index is one pair, because the engine has no extend or
  truncate and finality never changes. raae-04 §5.8.4 says this per-object rule "takes
  the place of" a per-key budget, so no per-epoch cap applies. The writer refuses an
  encryption that would pass the limit, or overflow a counter, with
  `workloadBudgetExceeded`. Accounted blocks per encryption are
  `ceil(|M|/16) + ceil(|segment_aad|/16) + 1`, counting the encoded segment AAD handed
  to the AEAD: our conservative reading of "Block accounting includes associated data
  and padding as in that analysis", since the draft gives no formula.
- **128-bit keys:** distinct epoch keys SHOULD stay below about 2^48 (raae-04 §5.8.6);
  `maxEpochKeysLog2` reports it and is not metered.

### What the host owns

Two parts of the raae-04 §5.8 accounting are outside any single writer's view, so the
host owns them whether or not it uses the SEAL engine:

- **Verification attempts.** raae-04 §5.8.7.4 counts the blocks of forgery attempts in
  `L_obj`: "Where a deployment admits such attempts, L_obj also counts the blocks of
  those the consuming protocol allows, which the encryptor does not observe." The
  engine's `L_obj` counts encryptions only. A host that lets an adversary submit
  ciphertexts for verification must meter those attempts itself.
- **The aggregate allocation.** raae-04 §5.8.2: the aggregate target's scope "includes
  all objects and epoch keys available to the adversary. Only the consuming protocol
  can see that scope". The engine applies the per-key and per-object figures used
  absent an allocation; dividing an aggregate target across objects is the host's.

The `UsageBudget` doc comment states the same.

## Resource exhaustion (raae-04 §6.1)

raae-04 §6.1 asks for two kinds of thing. Consuming protocols "MUST define and enforce
limits on segment and epoch counts, object and segment lengths, associated-data
lengths, allocations, storage, and verification work". Those limits are the host's:
the engine sets none beyond `segment_max`. Implementations "MUST check these limits
before allocating from untrusted counts or lengths", and "Offset and size arithmetic
MUST be checked for overflow and for bounds within the supplied object before
accessing data."

Checked against the geometry in `Sources/SEAL/Container.swift` and the envelope
parsing in `Sources/SEAL/Envelope.swift`:

- **No declared counts or lengths.** The layout carries no segment count or length
  field, and the envelope prefix is fixed-width. Every count is derived from the
  supplied byte count, so nothing is allocated from an attacker-declared size.
- **Bounds within the object.** `linearGeometry` checks the byte count against the
  header width before subtracting, and derives `n_seg` by division, so for every
  index below `segmentCount` the block range lies inside the object (the last block
  ends exactly at `objectByteCount`). Index accessors return `nil` past the end.
  `parseHeader` and the envelope reader check the byte count against
  the header or prefix width before slicing, and slice relative to `startIndex`.
- **Overflow.** Swift integer arithmetic traps rather than wraps, so an overflow
  cannot turn into an out-of-bounds access. On the read path none is reachable:
  every product `index · stride` is bounded by a byte count that already fits in
  `Int`, and `segment_max + Nt` is computed in `UInt64` and clamped. The envelope's
  `segment_max` is one of two values, so its stride is small.
- **Writer side.** `seal` computes the segment count as
  `bytes.count / chunk + (bytes.count % chunk == 0 ? 0 : 1)`, with
  `chunk = Int(clamping: segment_max)`, so no sum can pass `Int.max` even where
  `segment_max` clamps to it on a 32-bit platform. A `segment_max` above `Int.max`
  only clamps the stride, and no object that large can be held in memory there.
- **Attachments.** `SEALAttachment.geometry` takes the plaintext length from the caller
  and refuses one that is negative or above `Int.max / 2`, which leaves room for the
  header and padding, so its products and sums (c-01 §10.1) cannot overflow.
  `startDecryption` compares the supplied sizes with that geometry before it reads or
  allocates anything by them. Capping the length, and with it the header, is the host's.
- **Verification work.** `open` decrypts every segment, so its work is linear in the
  supplied object. Limits on object size and on repeated presentations are the
  host's.

## Implementation safety rails (beyond the spec text)

- **Segment AAD framing uses the real `LH`.** `Segment.aad*Mode` takes the message KDF,
  so an over-large `A_i` (> 65534 octets) frames to `0xFFFF || LH(A_i)` rather than
  colliding with another value.
- **Derived mode needs an MRAE AEAD under rewritable profiles.** raae-04 §4.5.3.2 says
  that with a non-MRAE AEAD derived nonce mode "MUST be confined to a profile whose
  discipline never re-encrypts a segment with a different plaintext or associated
  data". `PayloadSchedule.init` allows the pairing only under `SEAL-RO-v1`; unknown
  protocol IDs are treated as rewritable. The write-once non-MRAE pairing is only
  encryptable through the SEAL writer, which enforces write-each-index-once
  structurally; the unmetered `Segment.encryptDerived` refuses it
  (`writeOnceRequiresMeteredEncryptor`). Decryption is ungated. Cross-process and
  multi-writer discipline remains the host's.
- **The rewriter** (`resumeWriting` → `rewrite`, raae-04 §4.9.2) verifies the full read
  path first (commitment, then SnapVerify and finality over the presented set),
  recomputes the accumulator from the verified tags, preserves each segment's position
  including finality, rejects stale segment copies, and continues the budgets from the
  persisted `SEALUsageState`. It is pinned byte-exact against the D.17.1 deterministic
  rewrite (AES-256-GCM-SIV); D.16.1's random-nonce rewrite is pinned at the core layer and exercised through the engine's rewriter.
  `n_seg` never changes; extend and truncate are
  not implemented. There is no mid-authoring resume: an interrupted authoring pass
  restarts under a fresh salt, which raae-04 §4.5.3.2 requires of a non-MRAE
  derived-nonce writer anyway.
- **`nonce_mode` and `segment_max` are enforced on every segment path.** A segment
  call in the wrong mode throws `nonceModeMismatch`, and a plaintext (or implied
  plaintext, `len − Nt`) longer than `segment_max` throws `exceedsSegmentMax` before
  any AEAD work. raae-04 §5.8's length-dependent limits are computed at `segment_max`,
  so an oversized segment would silently weaken the metered bounds.
- **Verify-before-decrypt** (raae-04 §4.6, §4.9.1.2) is the safe path by convention,
  not by type: `PayloadSchedule.startDecrypt` re-derives at the published commitment
  length and verifies in constant time (raae-04 §6.10) before returning a schedule;
  the public `init` can still build an unverified one. Dropping a rejected schedule
  scrubs its keys, which meets raae-04 §4.9.1.2's "SHOULD zeroize derived key material".
- **Derived keys are not on the public API** ("snap_key … is not exposed through the
  interface", raae-04 §5.7). `payloadKey`, `snapKey`, `nonceBase` and segment keys are
  internal and held in zeroizing storage: `SymmetricKey` for keys, `SecretBytes` for
  `nonceBase`. Honest limit: the framing `extract_input` (which carries the ikm) is
  built in zeroizing storage only where CryptoKit exposes swift-crypto 5.0's span
  surface (macOS 27 / iOS 27 and newer); below that it is a transient `[UInt8]`.
  `Segment.derivedNonce` returns the nonce as a transient `[UInt8]` because the AEAD
  takes bytes. The caller-owned CEK and any register or stack copies are not
  scrubbable: long-lived secrets are bounded to zeroizing buffers, not to zero copies.
- **Pinned-nonce and pinned-salt seams** (`Segment.encryptRandom(… nonce:)`, the
  unmetered derived core, the salt-taking `seal`) are `package` or internal: reachable
  by the known-answer tests and the SEAL engine, never by consumers.
- **Host obligations** are on the DocC landing pages: unique `(CEK, salt)` per object,
  snapshot freshness (an old `(segments, snapshot)` pair replays), storing only the
  published snapshot state, budget persistence, and the two accounting duties above.

## Vectors (c-01 Appendix D)

Every printed block uses `CEK = 32×0xAA` and `salt = 32×0x04`; all but D.20, D.21 and
D.23 use `protocol_id "SEAL-RW-v1"`. Tests decrypt each segment (the AEAD tag proves
key, nonce and AAD) and re-encrypt the recovered plaintext under the vector's nonce,
pinning the ciphertext in both directions. How the JSON files are produced and checked is in `SOURCE.md`.
