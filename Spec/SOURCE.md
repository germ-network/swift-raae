# Spec source

This package implements SEAL random-access authenticated encryption as specified by two
companion Internet-Drafts (individual drafts, Informational, not CFRG-adopted):

| Draft | Date | Vendored text | Short name in citations |
|-------|------|---------------|-------------------------|
| draft-sullivan-cfrg-raae-04 | 2 November 2026 | `draft-sullivan-cfrg-raae-04.txt` | raae-04 |
| draft-sullivan-seal-concrete-01 | 2 November 2026 | `draft-sullivan-seal-concrete-01.txt` | seal-concrete-01 (or c-01 once defined) |
| draft-sullivan-cfrg-raae-02 | 13 July 2026 | `draft-sullivan-cfrg-raae-02.txt` | draft-02 / raae-02 (legacy only) |

- **Conformance target:** raae-04 plus seal-concrete-01. raae-04 defines the raAE
  primitive and the parameterized SEAL construction: the KDF combiner, `payload_info`,
  the key schedule, nonce modes, commitment, the snapshot-authenticator interface, the
  segment and top-level algorithms, and the usage limits. seal-concrete-01 defines the
  concrete parts: the AEAD and KDF code points (Tables 1 and 2), the `snap_id` and
  `nonce_mode` registries (Tables 3 and 4), the profiles (§3.2, Table 5), the
  serialization layouts (§4), the masked multiset hash (§5.1), the epoch digest tree (§5.3), the named
  instantiations (§7, Table 10) and the test vectors (Appendix D).
- **Legacy authority:** draft-02 is vendored only as the authority for the
  `SEALDraft02` product, which reads and writes the `SEAL-simple` objects earlier
  releases shipped. A draft-02 citation is correct only on that path
  (`Sources/RAAE/WireRevision.swift`, `Sources/SEALDraft02`, and the draft-02 tests).
- The dates are the ones in each text's header, and `RAAE.targetedDraft` names both
  targets. The texts are vendored unedited; correct a transcription error by
  re-vendoring, never by editing them.

Every section or table number in this repository's code, tests and docs names the
draft it cites, except that a bare number in a file whose subject is the raae-04
construction means raae-04. Section numbers moved between draft-02 and raae-04 (and
part of draft-02 moved into seal-concrete-01), so a number without a draft name in an
older commit is not evidence of anything.

## What changed from draft-02

The deltas that affect bytes or behaviour here:

- **`payload_info`** gains `segment_commitment` (raae-04 §4.4.1), one octet between
  `snap_id` and `nonce_mode`. This package emits `0x01` with the epoch digest tree
  (`snap_id 0x0003`) and `0x00` otherwise. Every derived value changes as a result.
- **Labels.** The snapshot key label is `"snap_key"` (raae-04 Table 4; draft-02 had
  `"acc_key"`). The masked multiset hash labels are `"acc_contrib"`, `"snap_acc"` and
  `"acc_mask"` (seal-concrete-01 §5.1; draft-02 had `"snapshot_tag"` and
  `"snapshot_mask"`).
- **Masked multiset hash.** The keyed snapshot is `Nh` octets, a MAC over
  `(n_seg, acc)`; `wrapped_acc` is a separate aux value that SnapVerify never reads
  (seal-concrete-01 §5.1). draft-02 published `wrapped_acc || snapshot_tag` as one
  value.
- **Profiles.** `SEAL-RO-v1` admits any `snap_id` (seal-concrete-01 Table 5), and a new
  `SEAL-AO-v1` exists. This package rejects `SEAL-AO-v1`, which it does not implement.
- **Named instantiations** gain an `instantiation_id` column and the `SEAL-log` row,
  and the row's `epoch_length` stands under every suite (seal-concrete-01 §7).
- **Usage limits.** Derived-nonce MRAE accounting is object-scoped (raae-04
  §5.8.7.4), replacing draft-02's per-key and per-segment pools.
- **Vectors** moved to seal-concrete-01 Appendix D, with new values (the printed
  blocks also changed `epoch_length`).

The envelope (`SEALEnvelope`) is this package's framing, not either draft's; its
version octet moved from `0x01` to `0x02` with the key schedule.

## Vectors and `Spec/tools`

seal-concrete-01 Appendix D says its vectors live in a JSON file in the draft
repository. That file is not reachable, so the vendored vectors are transcribed from
the text instead:

- `Spec/tools/extract_d.py` parses D.1, D.5, D.9, D.16.1, D.17.1, D.21 and D.23 out of the
  vendored seal-concrete-01 text and writes one JSON file per block. As it goes it
  re-derives every printed KDF value with `Spec/tools/kdfcheck.py`, an independent
  HKDF-SHA-256 implementation of the raae-04 two-step combiner that shares no code with
  the Swift package: commitment, `payload_key`, `snap_key`, `nonce_base`, each epoch
  and segment key, each derived nonce, each contribution, the accumulator, `snap_acc`,
  and for the rewrite blocks the new contribution, delta, accumulator and `snap_acc`.
  For D.21 it re-derives every printed value: the commitment, `snap_key`, the leaves of
  segments 0 and 1 from the ciphertexts and tags of D.20.1, and the epoch heads and
  snapshots, keyed and public, at counts 4 and 2. The text prints no ciphertext for
  segments 2 and 3, so of their leaves only the counters are checked, and the public
  values are checked here only. Any mismatch stops the run.
- Values that are not KDF outputs (ciphertexts, tags, segment AADs and random nonces)
  are transcribed, not recomputed. The Swift known-answer tests pin them by
  decrypting and re-encrypting under the vector's inputs.
- Values the text does not print are derived from the printed ones, and each JSON
  file lists them under `derived_fields`: `wrapped_acc` and `new_wrapped_acc` (from
  `acc` and the `acc_mask` derivation of seal-concrete-01 §5.1), and D.23's
  `stored_object_hex` (salt, commitment, ciphertext and tag in the reduced linear
  layout of seal-concrete-01 §4.5).
- `Spec/tools/attachment.py` computes whole `SEAL-attachment` objects, which neither
  draft has a vector for. It is written from the drafts' text with the Python standard
  library only, on `kdfcheck.py` and a plain-Python AES-256-GCM that it first checks
  against the D.9 and D.23 segments. The leading slot is filled by the rule in
  `NOTES.md`, which is this package's choice and not the draft's.
- D.22, the negative SnapVerify vector, prints no values ("regenerated with the rest
  of the corpus"). `MaskedMultisetHashTests.tamperedTagFailsVerify` takes its place:
  it flips the first octet of D.16.1's `tag_0` and checks that verify rejects.

To reproduce the vendored files:

```sh
python3 -I Spec/tools/extract_d.py Spec/tools Spec/draft-sullivan-seal-concrete-01.txt <outdir>
python3 -I Spec/tools/attachment.py Spec/tools Tests/TestSupport/Vectors <outdir>
```

The output is byte-identical to `Tests/TestSupport/Vectors/D*.json` and
`Attachment.json`, which every test
target reads through the internal `TestSupport` target. `python3 -I Spec/tools/kdfcheck.py` alone prints the
`SEAL-simple` schedule under both the draft-02 and raae-04 encodings.

The legacy path is pinned separately: `F23.json` is draft-02's Appendix F.23
`SEAL-simple` vector, and `Tests/SEALDraft02Tests/Vectors` holds two golden objects
produced by the shipped release, one per shipped cipher suite (AES-256-GCM in a
version-1 envelope, ChaCha20-Poly1305 bare), whose commitments re-derive with
`kdfcheck.py` under the draft-02 encoding.

## Resync procedure

On a new draft revision: vendor the new text next to the old, update the table above
and `RAAE.targetedDraft`, re-run `extract_d.py` against it (adjusting the block list
if Appendix D was renumbered), diff the regenerated JSON against the vendored files,
then sweep the repository for section and table citations and check each against the
new text.
