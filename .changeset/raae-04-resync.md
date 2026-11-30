---
"@germ-network/swift-raae": minor
---

Target draft-sullivan-cfrg-raae-04 and draft-sullivan-seal-concrete-01, and add a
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
