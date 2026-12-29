# Compiled native libraries — sources withheld pending audit

These are the compiled, stripped native libraries implementing the
Structured-Lattice-Sign signature and the loop KEM behind the stable
C API in `../include/offchaincoin_pq.h`:

- `android-arm64/liboffchaincoin_pq_jni.so` — Android wallet (arm64)
- `android-x86_64/liboffchaincoin_pq_jni.so` — Android wallet (x86_64)
- `linux-x86_64/liboffchaincoin_pq.so` — validator node (Linux x86_64)

Each `.so` also ships as a `.so.b64` base64 copy (the repository is
pushed as UTF-8 text); decode with `base64 -d` and verify against
`SHA256SUMS.txt` before use. The two Android libraries are byte-for-byte
the ones inside the signed wallet APK of the `wallet-v42` release
(verified by SHA-256 on 2026-12-29).

The implementation sources are **not published** pending independent
audit and a disclosure decision by the author. The primitives are
unaudited; the loop KEM is not claimed to be a standardised
post-quantum algorithm. Use is under the repository's
source-available test licence (see `../LICENSE`): compiled libraries
may be used only as part of the wallet or node built from this
repository, for non-commercial testing.
