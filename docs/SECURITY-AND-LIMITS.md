# Security model and honest limits

## Two different quantum problems

- **Structured-Lattice-Sign** — identity, batch signatures, node
  identity, receipts, governance votes. Anti-impersonation.
- **Loop KEM** — confidentiality: sealing transfers to a payment key,
  phone↔node and node↔node session keys.

Breaking the system requires breaking both, on two different
problems. Coin fingerprints are SHA-512 (Grover-resistant margin
toward 256 quantum bits); AES-256-GCM protects password files and
backups (Grover ~128 bits).

## Honest limits — read before trusting

- **Unaudited.** Both primitives await external audit. The loop KEM
  survived economical falsification phases 1–12 and is *designed* to
  resist quantum attack; it is **not yet called post-quantum**.
  N=701 is the honest declaration point (~128 quantum bits estimated).
- **Primitive sources are not published.** This repository contains
  protocol, app and node sources plus the native C API header; the
  signature and loop-KEM implementations are withheld pending audit
  and disclosure decisions.
- **QR coins are bearer instruments**, unsigned (a 3,357-byte PQ
  signature does not fit a readable QR): whoever photographs the code
  can redeem first. Defence: deduct-on-generate, reclaim only via
  validator rotation, small amounts.
- **Quorum, not BFT; currently one validator.** Multi-node
  prepare/commit/replica was field-tested with three validators;
  since 25 Dec 2026 nodes 1/2 are excluded/terminated and node 0
  runs alone (epoch 7, quorum 1), so there is no quorum
  intersection until new validators join by governance. With
  N>1 safety assumes an honest quorum
  majority; a malicious majority is out of scope. Replicas converge
  asynchronously via durable outbox.
- **Wallet state anchor (v42, anti-rollback; parity restored).**
  According to Daniele the first, non-quantum version already
  kept a database hash in the private key space checked at
  startup; the PQ rewrite lost that control and v42 restores it
  (original sources are not in this workspace, so no historical
  detail is claimed beyond his statement). The Bluetooth
  protocol accepts already-valid coins offline, so its
  anti-double-spend cannot rest on a database the owner can roll
  back. Since v42 every wallet-state mutation (import, Verify
  rotation, Bluetooth reserve/send/receive/retry, QR/file
  reserve/confirm/reclaim/receipt import, export-pending binding,
  clock/trusted-time updates, and the external identity/
  payment-key/contacts files and security preferences) is hashed
  canonically (SHA-512, versioned `OCCPQ-STATE-ANCHOR/1`, sorted
  serialization of all coin statuses, reservations, receipts,
  outgoing batches with reclaim anchors, quorum attempt, learned
  validators) and anchored in Android Keystore: Android Keystore
  stores no arbitrary data and any hash file in app data would
  roll back with the database, so the monotonic counter + state
  hash are encoded in the **alias** of a hardware-backed
  (StrongBox if available, else TEE; software keystore rejected,
  fail-closed like attestation) AES key that is never used for
  encryption. Commit order per mutation: create next anchor key,
  write database atomically (tmp + fsync + rename), delete
  previous anchor key. Startup, before any coin operation,
  recomputes the hash: match = proceed; two consecutive anchors
  with the database on either side = crash mid-commit, delete the
  interrupted side (a mutation that never returned externalized
  nothing); anything else = rollback/tamper, fail closed with a
  clear message, no coins deleted, recovery is restoring the
  correct state on that phone or the payment-key-backup /
  governance recovery path. Consequences, stated precisely:
  (1) database backup -> offline spend -> database restore is
  blocked on the same phone, and a database restored on another
  phone is blocked because the TEE anchor key is non-exportable
  and simply absent there — a cloned database alone is never
  spendable; (2) legitimate migration/recovery on a new phone is
  the explicit payment-key-backup restore + coin/vault import as
  `pending` + online Verify seed rotation (old seeds die) or
  governance replace-lost, after which the new phone's own anchor
  governs; the anchor is never weakened to make a database
  restore work. Limits: v41->v42 install-over anchors existing
  state trust-on-first-use (pre-upgrade tampering undetectable);
  deleting app data + Keystore keys is a new empty wallet (old
  coins only via legitimate backup/recovery); root/bootloader
  compromise is out of scope and is what hardware attestation
  detects; the anchor proves state continuity on one phone, it
  does not replace the independent audit.
- **Key custody**: payment-key private key is PIN-encrypted, not yet
  Android Keystore/biometrics (state anchor above is TEE-backed;
  payment-key custody migration remains pending); backup security rests on its password
  (minimum 12 chars, PBKDF2-HmacSHA512 600,000 iterations).
- **Client recognition (signed-release v30-v40)**: Bluetooth HELLO pins the stable
  release signer certificate SHA-256
  `653c22c86689805b30a255ce058c84b7b339e34d3326475dcf0a9d8fd4da60b6`,
  verified reciprocally plus own-certificate self-check. Since
  v35/BT-v7 (root pin corrected v36) each Bluetooth session also
  exchanges reciprocal Android Key Attestation evidence (peer
  challenge, TEE/StrongBox chain to a pinned Google root, package
  + pinned signer digest, leaf signature over the HELLO
  transcript). Both field phones reported VERIFIED and completed
  Bluetooth transfers, so **v37 enforces it** (`ENFORCE=true`):
  unavailable or failed evidence — software level, unpinned root,
  package/signer mismatch, wrong challenge/transcript — is
  rejected before AUTH and before any coin batch; a fresh sender
  reservation is released by the caller, an uncertain-batch retry
  stays reserved to the same receiver, and no coins are lost
  either way. Online, Key Attestation (challenge-bound,
  package+signer verified server-side, per-request leaf-key
  signature, multi-root Google bundle) is **enforced on the live validator** (all three
  then-live validators on 24 Dec; node 0 alone since 25 Dec) (`OCC_REQUIRE_ATTESTATION=1`, fail-closed):
  both phones passed the diagnostic against every node and a
  1-coin QR Verify succeeded after each node was enforced. A
  clone's own coins are rejected by the registry regardless, and
  a differently signed app cannot redeem genuine coins online or
  receive them by Bluetooth. Remaining attestation limits:
  follow Google root rotation (wallet pins legacy RSA + CA1; PQC
  root not yet pinned in the wallet), revocation status not yet
  checked automatically and not checkable offline over Bluetooth,
  phones without usable TEE/StrongBox attestation are excluded
  from both paths.
- **Test coins have no monetary value** until a launch decision,
  issuance rules and audit. No production value transfer yet.
- If the KEM+signature package is ever sold by exit, an irrevocable
  free licence to keep using the signature in OffChainCoin must be
  reserved; the stable C API is the plan B for swapping primitives.

## No-false-coins invariants (field-found, field-fixed)

1. Payment artifact generation deducts coins durably first (QR, file).
2. Reclaim never returns coins directly to valid — pending + rotation;
   v33/v34 reclaim is delayed 7 days and receipt import removes the batch.
3. Definitive validator rejection removes coins from pending;
   transient failure keeps them pending.
4. Double redemption is rejected by seed rotation in the registry.
6. Wallet state is hardware-anchored (v42): a rolled-back or
   tampered database, or one restored without its TEE anchor
   key, fails startup before any coin operation.
5. Incompatible protocol versions are rejected; no downgrade.

- **Self-generated issuance shares.** Add-coins proposers create only
  a draft; each operator generates share seeds locally and submits
  signed fingerprints. This removes proposer knowledge of other
  shares, but a malicious operator can still refuse to prepare
  (issuance then expires unissued) and primitives remain unaudited.
- **Bootstrap table signed and anchored (v41).** The wallet pins the
  genesis validator (node 0 fingerprint + `sign_pk`) in the signed
  release; `/servers` is a PQ-signed envelope (`OCCPQ_SERVERS_V1`,
  1 h TTL) accepted only from the pinned anchor or a previously
  learned validator, with fingerprint binding, epoch anti-rollback
  and same-epoch set equality. Unsigned tables are rejected. A
  lying first-contact bootstrap cannot invent a validator set
  without the anchor secret key; residual risks are replay of a
  genuine table within its TTL, anchor-key compromise, and — if the
  anchor is ever excluded — fresh wallets needing a release that
  pins the new anchor set (existing wallets follow learned-key
  continuity). Deploy node first, then wallet v41.

- **DDoS is infrastructure.** Per-IP endpoint rate budgets (node +
  nginx) cap PQ-signing/verification CPU burn, but a volumetric
  flood cannot be absorbed by a t3.micro; upstream mitigation
  (AWS Shield / Cloudflare on a real domain) is a pre-launch
  decision. See `docs/DDOS-HARDENING.md`.

- **v38 pre-launch fixes (2026-12-25)**: online payloads loop-KEM
  sealed (no seed plaintext over TLS; legacy only behind explicit
  `OCC_ALLOW_LEGACY_PLAINTEXT=1` migration flag), reclaim delay on
  monotonic/trusted time (wall-clock jump cannot unlock), and
  negative-Verify cooldown per attestation key fingerprint
  (2/4/8/16 min, fifth 24 h, success resets, cheap 429 before
  decapsulation). Cooldown binds a key fingerprint, not a device:
  a fresh attestation session mints a new key, so it complements
  attestation enforcement and rate budgets rather than replacing
  them.
