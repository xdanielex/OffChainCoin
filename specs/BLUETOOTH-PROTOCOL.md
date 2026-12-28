# Bluetooth transfer protocol (protocol version 7)

Status: current protocol as implemented (`android-app/.../Protocol.kt`,
`BtAttestation.kt`, `Attestation.kt`, `StateAnchor.kt`), including
the reciprocal hardware-attestation round, enforced. This spec
describes the current state only; change history lives in the
README/changelog. Where spec and code disagree, the code and its
tests win and this file must be fixed.

## Framing and version control

- RFCOMM service `OffChainCoinPQ`,
  UUID `6f666663-6861-696e-7067-000000000001`.
- Frames: 4-byte big-endian length (payload + 1), 1-byte type, payload.
  Types: HELLO=1, CHALLENGE=2, AUTH=3, BATCH=4, ACK=5, NACK=6,
  ATTEST_CHALLENGE=7, ATTEST=8.
  Maximum frame 16 MiB; invalid length aborts the session.
- `PROTOCOL_VERSION = 7`. HELLO is signed and binds: magic
  `OFFCHAINCOIN-PQ-BT`, protocol version, app `versionCode` (peers must match exactly),
  package id `dev.offchaincoin.pqdemo`, session UUID, role
  (`sender`/`receiver`), sign-key fingerprint, KEM-key fingerprint,
  and the sender's own release-signer certificate SHA-256 digest,
  followed by both public keys and the signature over header+keys.
- **Signer anchor:** the only accepted digest is the pinned stable
  release certificate
  `653c22c86689805b30a255ce058c84b7b339e34d3326475dcf0a9d8fd4da60b6`
  (`SignerAnchor.PINNED_SIGNER_SHA256`). Verification is reciprocal:
  each side checks the peer HELLO digest against the pin, and each
  app refuses Bluetooth if its own installed certificate (read at
  runtime via PackageManager signing info) is not the pin. A
  modified/re-signed app with the same package and versionCode but a
  different certificate is rejected with
  `Unrecognized app signature: install the official release`.
- Any mismatch (version, versionCode, package, role, session,
  fingerprint, signature, signer digest) → NACK + termination.
  **No downgrade:** any other protocol version or build without
  version control is rejected. Both phones must run the same
  signed release.

## Hardware attestation round (enforced)

After HELLO exchange and before AUTH/batch, each side challenges the
other with a fresh 32-byte ATTEST_CHALLENGE nonce (receiver first).
The answer (ATTEST) is either an explicit unavailable marker with a
reason, or an Android Key Attestation certificate chain (leaf first)
for a TEE/StrongBox EC key generated with that challenge, plus a
leaf-key ECDSA signature over
`OFFCHAINCOIN-PQ-BT-ATTEST/1|session|role|myFp|peerFp|challengeHex|SHA512(myHello)|SHA512(peerHello)`.
The verifier checks: chain signatures and validity, root self-signed
and SHA-256 fingerprint in the pinned Google root set (legacy RSA
factory root + Key Attestation CA1 P-384; Google rotated roots in
2026 and also publishes a PQC root, not yet pinned), first
attestation extension occurrence only, challenge equality,
`attestationSecurityLevel` TEE (1) or StrongBox (2) — software (0)
rejected — attestationApplicationId package
`dev.offchaincoin.pqdemo` and signer digest equal to the pinned
release certificate, and the leaf signature over the transcript.
A patched app claiming the pinned digest in HELLO cannot produce
this evidence: secure hardware binds the real signer digest.

**Enforcement policy:** `BtAttestation.ENFORCE=true`. The
result (verified TEE/StrongBox + root fingerprint prefix,
unavailable, or failed + reason) is shown in the transfer status;
unavailable or failed evidence is NACKed and the session ends
**before AUTH and before any coin batch**, with status
`Hardware attestation rejected: peer attestation: ... — transfer
rejected before AUTH; no coins moved`. A fresh sender reservation
is still pre-transmission (`mayHaveReachedPeer=false`) and is
released by the caller; a retry of a previously uncertain batch
stays reserved to the same receiver. No coins are lost in either
case, and the receiver accepts nothing. Root pins are checked
against Google's published roots
(https://android.googleapis.com/attestation/root). Phones without
usable TEE/StrongBox attestation cannot transfer by Bluetooth.
Revocation
status (https://android.googleapis.com/attestation/status) is not
checked offline over Bluetooth. Menu → *Attestation check* runs the
same verification as a local self-test and against the bootstrap
validator online.

## Mutual authentication

Receiver sends a 32-byte CHALLENGE nonce; sender replies AUTH =
signature over `OFFCHAINCOIN-PQ-BT-AUTH/2|session|sender|senderFp|receiverFp|nonce`.
Sender then challenges receiver symmetrically (`receiver` role).
Both directions prove possession of the HELLO signing key before any
coin moves.

## Batch, reservation, ACK

- Sender coins are durably reserved in the wallet before connecting.
  If a previous attempt may have reached the peer
  (`mayHaveReachedPeer`), retry is allowed **only to the same
  receiver fingerprint**.
- Batch = signed coin package (coins.txt + signature.bin +
  pubkey.bin + transfer-id.txt; embedded public key must match the
  HELLO key) sealed with the loop KEM to the receiver's KEM key
  (ciphertext + ChaCha20/HMAC seal, counter 1 — see PQ-DESIGN).
  `mayHaveReachedPeer` + recipient fingerprint are persisted
  **before** the first ciphertext byte is written.
- Receiver decapsulates, opens, verifies the package signature, and
  persists the receipt (transfer id → coin count + coins digest) and
  the coins **before** sending ACK. Received Bluetooth coins enter
  the wallet as **valid** directly — no online Verify is needed for a
  Bluetooth delivery (unlike QR/file import, which lands in
  `pending`).
- ACK = signature over
  `OFFCHAINCOIN-PQ-BT-ACK/3|transferId|session|SHA512(batch)|coinCount`.
  Sender finalizes (removes reserved coins) only after verifying ACK.
- Idempotent retry: same transfer id with identical content is ACKed
  again without duplication; same transfer id with different content,
  or a coin id already in the wallet, is NACKed as a conflict.
- Interruption at any point loses no coins: sender keeps the durable
  reservation, receiver keeps the durable receipt; retry converges.

## Honest limits

- Hardware attestation is enforced on both paths: Bluetooth
  (above) and online redemption on the live validator
  (node 0 alone, epoch 7)
  (`OCC_REQUIRE_ATTESTATION=1`; see ONLINE-QUORUM-GOVERNANCE.md
  and OPERATOR-RUNBOOK §18). A patched or differently signed app
  without valid TEE/StrongBox evidence for the official
  package/signer is rejected before AUTH/batch and cannot
  prepare/commit online.
- Attestation operations: follow Google root rotation (wallet
  pins legacy RSA + CA1; the PQC root is not yet pinned in the
  wallet), revocation status is not yet checked automatically
  and cannot be checked offline over Bluetooth, and phones
  without usable TEE/StrongBox attestation cannot transfer.
- Sender/receiver wallet state is hardware-anchored: the
  durable reservation and receipt above live in a database whose
  canonical hash + monotonic counter are anchored in a TEE/
  StrongBox Keystore key alias, verified at startup before any
  transfer. Backing up the database, sending by Bluetooth, and
  restoring the database cannot resurrect the spent coins; a
  database restored on another phone has no anchor key there
  (non-exportable) and is blocked. Changing phone is export coins
  + payment-key backup on the source, install + re-import keys +
  re-import coins as pending + Verify/seed rotation on the new
  phone, which creates its own anchor. See
  docs/SECURITY-AND-LIMITS.md.
- Primitives unaudited; loop KEM not called post-quantum.
