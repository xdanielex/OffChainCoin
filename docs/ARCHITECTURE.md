# Architecture

## Paradigm: coin, not ledger

Current cryptocurrencies digitised the scribes' register: an eternal
list of who paid whom, consulted for every payment and guarded by
miners/validators. OffChainCoin returns to the coin in the pocket.
A coin is a 32-byte bearer seed held by the wallet. Spending offline
moves seeds hand-to-hand; no server is consulted. The register exists
only at redemption: when a wallet comes online, the validator checks
each coin's SHA-512 fingerprint against its registry, rotates the
seed (new seed, new fingerprint registered) and returns a signed
receipt. The old seed is dead: double redemption is rejected with
`seed_mismatch_or_already_redeemed`.

## Wallet states and the no-false-coins rule

Coins are `valid` (spendable), `pending` (received, awaiting online
verification) or durably reserved-out. The governing principle, found
in field testing: **generating a payment artifact deducts the coins
immediately and durably, before the artifact exists.**

- QR payment (max 10 coins): generation moves coins to a persisted
  reserved batch before the code is shown; they are not spendable by
  Bluetooth, file export or a second QR. Confirm delivery removes
  them; reclaim is explicit, warned, blocked for 7 days (v33, UI dedupe v34), and
  returns coins only to `pending` with a fresh seed — never straight
  to valid.
- File export (password, KEM-sealed to a contact, or sealed to self
  as a vault): coins are reserved before the file is written. A
  verified written payment file stays reserved awaiting the
  recipient signed delivery receipt (v33, UI dedupe v34); seal-to-self vault
  confirms immediately. Reclaim is blocked 7 days.
- Signed delivery receipt (v33, UI dedupe v34): recipient import of a signed coin
  file or `OCCPQ3` QR generates a PQ-signed receipt binding batch,
  package/payload hash, exact coin ids, recipient payment/identity
  fingerprints and timestamp (no seeds). Sender import confirms
  delivery and makes reclaim impossible for that batch. Payment is
  final only after recipient Verify or sender receipt import.
  Spec: `specs/DELIVERY-RECEIPT.md`.
- **State anchor (v42).** Every state mutation above funnels
  through one anchored save: canonical SHA-512 of the whole wallet
  state (coins in every status, reservations, receipts, outgoing
  batches/reclaim anchors, quorum attempt, learned validators,
  identity/payment-key/contacts files, security preferences) plus a
  monotonic counter, encoded in the alias of a TEE/StrongBox
  Keystore key created before the atomic database commit and
  replacing the previous anchor after it. Startup verifies the
  database against the hardware anchor before any coin operation;
  rollback/tamper/other-phone database restore fails closed, crash
  mid-commit recovers from the two-anchor window, v41 install-over
  is trust-on-first-use. This is what makes deduct-on-generate
  survive a database restore, which the Bluetooth path (valid
  coins offline, no Verify) depends on.
**Changing phone (official procedure, Daniele 2026-12-26).** There
is no wallet-database migration. On the old phone: export the coins
(Export Coin deducts/reserves them on the source by
deduct-on-generate) and back up the payment key. Install the app on
the new phone (it creates its own identity and its own TEE state
anchor), re-import the payment key from backup, re-import the coin
files — they land in `pending` — and Verify online: seed rotation
makes them `valid` and kills the old seeds. Only then are the coins
spendable on the new phone. Restoring the wallet database alone, on
the same or another phone, without the matching TEE anchor key is
blocked at startup by design; that is the anti-rollback guarantee,
not a missing migration feature.
- Verification: a definitive validator rejection (already redeemed /
  invalid / unknown) removes the coin from `pending` too — no false
  coins stuck in the wallet. A transient failure (network down,
  timeout, 5xx) keeps coins pending for retry. Mixed batches: good
  coins verify, only rejected ones are removed.

## Offline transfer paths

- **Bluetooth** (protocol v7, signed-release app v42; attestation enforced since v37): mutual signed HELLO with
  protocol-version control (incompatible versions rejected, no
  downgrade) and pinned release-signer digest, reciprocal hardware
  attestation enforced before AUTH (TEE/StrongBox chain to a pinned
  Google root, package + pinned signer, transcript-bound leaf
  signature; unavailable/failed evidence rejected, no coins move),
  nonce authentication, signed batch package sealed with the loop
  KEM, durable reservation/receipt, signed ACK, idempotent retry.
  Delivered coins are valid immediately — Bluetooth needs no online
  Verify, unlike QR/file import which lands in `pending`.
  Full spec: `specs/BLUETOOTH-PROTOCOL.md`.
- **QR code**: bearer instrument for small amounts (a PQ signature
  does not fit a readable QR); deduct-on-generate rule above applies.
- **File**: password-encrypted (AES-256-GCM), or sealed to a known
  recipient payment key with the loop KEM (no password), or sealed to
  oneself as a quantum vault. Deliverable by e-mail, messaging, USB,
  printed QR sheet — existing infrastructure.
- **Payment key**: a dedicated loop-KEM keypair, separate from the
  Bluetooth identity; public key shared by QR/text/file, private key
  PIN-encrypted. Encrypted backup file + printable multi-QR sheet;
  restore verifies fingerprint and an encap/decap roundtrip before
  replacing any existing key. Whoever holds backup + password owns
  the vault coins: guard it like physical gold.

## Online redemption

Bootstrap URLs (HTTPS, no path) in app settings, plus learned active
validator URLs, the pinned genesis-anchor URL last, and a signed,
anchored `/servers` table in the wallet (v41: PQ signature over the
exact core bytes, 1 h TTL, anchor-or-learned signer, fingerprint
binding, epoch anti-rollback, same-epoch set equality; unsigned
tables rejected).
Redemption is a quorum protocol: `GET /servers` for the validator
table, `POST /prepare` to every quorum member (all if N<=3, else
random majority), `POST /commit` through one coordinator,
`POST /abort` for stale attempts, PQ-signed internal
commit/replicate with durable outbox. Legacy `POST /riscatta` is
single-node only. Stale-quorum recovery, governance (majority
join/exclude, two-thirds issuance, self-generated shares, payment-key
registry, email notification) and endpoint rate budgets are specified
in `specs/ONLINE-QUORUM-GOVERNANCE.md`; Bluetooth in
`specs/BLUETOOTH-PROTOCOL.md`; abuse controls in
`docs/DDOS-HARDENING.md`. Android Key Attestation is enforced on the live validator
(all three then-live validators 24 Dec; node 0 alone since 25 Dec) for prepare/commit (Google root bundle
installed, `OCC_REQUIRE_ATTESTATION=1`, fail-closed; both field
phones verified against every node, 1-coin QR Verify OK after each
node was enforced). No RSA/Ed25519/EC anywhere in the new coin
design (EC appears only inside Android hardware attestation).

## Sizes and speed (measured)

| Object | Bytes |
|---|---:|
| Signature public / private key | 2,080 / 2,048 |
| Signature | 3,357 |
| Loop KEM (N=701) public / private key | 1,088 / 1,316 |
| Loop KEM ciphertext / shared secret | 2,189 / 32 |
| Coin seed | 32 |

Offline cost per coin stays 32 bytes; signature + KEM ciphertext are a
fixed ~5.6 KB per transfer, amortised over the batch. KEM cycle
~2.7 ms on the build VM; deterministic per-coin key derivation from a
32-byte master secret + counter keeps phone storage small.

## Energy

No proof-of-work, no global register updated per payment. Most
transactions happen offline in shops; servers are used only for
redemption/validation, and transport reuses existing infrastructure
(e-mail, messaging, paper QR). Energy per payment is therefore close
to the energy of the two phones involved. Comparative numbers should
only be quoted with a declared model (nodes, offline transactions per
redemption, validation frequency).
