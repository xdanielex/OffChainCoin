# Android wallet

Kotlin wallet sources (`app/src/main/java/dev/offchaincoin/`),
JNI bridge (`jni/`), OpenSSL shim for Android (`shim/`). English-only
UI. The app links the private native PQ library through
`../include/offchaincoin_pq.h`; primitive sources are not published
here (see `../node/native/README.md`). Current field version: v40 (signed release, signed delivery
receipt, 7-day reclaim delay with monotonic/trusted-time clock,
reserved-batch UI dedupe, reciprocal Bluetooth hardware
attestation enforced since v37, online payloads loop-KEM sealed
since v38, Verify-stall fix v39, resource-bounds timeouts v40), stable release signing
certificate pinned in Bluetooth HELLO, protocol-version control
rejects cross-version Bluetooth transfers.

**Attestation check menu (wallet v35+, enforced v37).** Menu →
*Attestation check* offers two diagnostics, for users and
operators:

- *Run self-test on this phone* — the phone generates a TEE/
  StrongBox attestation key locally and verifies its own evidence
  exactly as a Bluetooth peer would (chain to a pinned Google
  root, package + pinned signer, challenge). Expected:
  `Attestation self-test: TEE verified, root ...`. A FAILED or
  unavailable result means this phone cannot transfer by
  Bluetooth in the enforced builds (v37+; software attestation, unpinned root or broken
  chain) — report the exact reason.
- *Check online attestation (bootstrap server)* — the phone runs
  the challenge/verify exchange against the configured bootstrap
  validator. Expected: `Online attestation OK at https://...`.
  `attestation_root_not_configured` means the operator has not
  installed the Google root bundle yet; `attestation_invalid`
  with a detail means the validator rejected the chain — stop
  and fix before enabling enforcement. Operators point Bootstrap
  settings at each validator in turn to prove every node
  (OPERATOR-RUNBOOK §18.2), then restore the usual bootstrap.
