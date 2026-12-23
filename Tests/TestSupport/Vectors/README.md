# Test vectors

`D1`, `D5`, `D9`, `D16`, `D17`, `D21` and `D23` are transcribed from Appendix D of
draft-sullivan-seal-concrete-01 by `Spec/tools/extract_d.py`, which also re-derives
every printed KDF value with the independent `Spec/tools/kdfcheck.py`. The draft's own
JSON corpus is not available, so values the text does not print (`wrapped_acc`,
`new_wrapped_acc`, `stored_object_hex`) are computed, and each file lists them in
`derived_fields`. `D16` and `D17` embed the rewrite step of D.16.1 and D.17.1. `D21` holds
the component values of the epoch digest tree, with its first two ciphertexts from D.20.1.

`Attachment.json` is not from either draft, which have no end-to-end `SEAL-attachment`
vector. `Spec/tools/attachment.py` computes it from the drafts' text, sharing no code
with the package: whole objects under the row's parameters (two segments, one, and an
empty plaintext), over several epochs, and with a padded leading slot, each as its header and the SHA-256 of the object.

`F23.json` is the one remaining draft-02 vector: draft-sullivan-cfrg-raae-02 Appendix
F.23, the `SEAL-simple` object shipped clients produced. It pins the legacy key
schedule (its `payload_info` has no `segment_commitment`).

These files are resources of the internal `TestSupport` target (not a product), which
every test target depends on, so each vector exists once. `Tests/SEALDraft02Tests/Vectors`
holds the two draft-02 golden objects, which only that target reads.
