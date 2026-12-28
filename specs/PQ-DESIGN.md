# OffChainCoin PQ design (summary)

Status: current implemented system (node 0 alone, membership
epoch 7, t3.small, 3,018 test coins; Bluetooth and online
hardware attestation enforced; online payloads loop-KEM sealed;
wallet state hardware-anchored). This spec describes the current
state only; change history lives in the README/changelog. Full
detail: `specs/BLUETOOTH-PROTOCOL.md`,
`specs/ONLINE-QUORUM-GOVERNANCE.md`, `docs/ARCHITECTURE.md`,
`docs/SECURITY-AND-LIMITS.md`, `docs/CHANGELOG.md`.

- Identity: Structured-Lattice-Sign keypair (pk 2,080 B, sk 2,048 B,
  sig 3,357 B). Batch signature over the coin package; embedded
  public key must match the handshake/HELLO key.
- Confidentiality: loop KEM at N=701 (pk 1,088 B, sk 1,316 B,
  ct 2,189 B, ss 32 B), full FO transform, implicit rejection.
  Designed to resist quantum attack, unaudited, not yet called
  post-quantum. N=701 is the honest declaration point
  (~128 quantum / ~151 classical bits estimated); parameters are
  modulable toward higher levels.
- Two different quantum problems: signature = identity /
  anti-impersonation, KEM = confidentiality. An attacker must break
  both. Both unaudited.
- Canonical formats (field-found, do not regress): the loop-KEM LDPC
  graph uses a canonical portable shuffle — never `std::shuffle`,
  whose result differs between libstdc++ and libc++ and silently
  broke server→Android sealing. Decapsulation accepts canonical plus
  legacy graphs during migration. Sealed packages use ChaCha20
  initial counter **1** (app format), with a counter-0 fallback only
  after MAC verification for pre-fix seals.
- Coins: 32-byte bearer seed; registry stores SHA-512 fingerprints,
  never seeds. Redemption rotates seeds; signed receipts; idempotent
  request ids; double redemption rejected. Derived per-coin keys
  from a 32-byte master secret + counter (SHAKE256,
  domain-separated) where key material is needed.
- Offline: Bluetooth protocol v7 (signed HELLO version control, no
  downgrade, pinned release signer; reciprocal TEE/StrongBox
  hardware attestation enforced before AUTH; mutual AUTH; signed
  package sealed with loop KEM; durable reservation/receipt;
  idempotent retry; delivered coins are valid immediately).
  Online redemption likewise requires hardware attestation on the
  live validator (fail-closed; enforced on all three then-live
  validators 24 Dec). QR bearer ≤10 coins, unsigned, with
  deduct-on-generate; QR/file imports land in `pending` until online
  Verify. File export password / KEM-sealed / self-vault with
  reserve-before-write; signed delivery receipt + 7-day reclaim
  delay (specs/DELIVERY-RECEIPT.md); reclaim only to pending; definitive
  rejection removes pending coins, transient failure keeps them.
- Wallet state anchor: canonical SHA-512 of all
  security-relevant wallet state + monotonic counter in the alias
  of a TEE/StrongBox Keystore key (software rejected), rotated on
  every mutation (create next anchor -> atomic DB commit -> delete
  previous), verified at startup before any coin operation.
  Database rollback/tamper and other-phone database restore (no
  exportable anchor key) fail closed; crash mid-commit recovers;
  install-over from a pre-anchor build is trust-on-first-use.
  Phone change = export coins
  (deduct-on-generate on source) + payment-key backup, install,
  re-import keys, re-import coins pending, Verify seed rotation;
  new phone creates its own anchor. No database migration exists.
- Online: HTTPS bootstrap with learned validator URLs and membership
  epoch anti-rollback; quorum prepare/commit/abort/replica (all if
  N≤3, else random majority; no single-node fallback); stale-quorum
  recovery after exclusion. Governance: join/exclude simple
  majority, issuance two-thirds, no immune node, 1,000-coin
  endowment on first acceptance only (rejoin = 0), operator
  payment-key registry, email vote notification, self-generated
  issuance shares (proposer never knows other operators' seeds),
  equal floor shares with indivisible remainder not issued.
- Economics: no spender fees; validator costs by agreed issuance
  under governance. Dilution cap/rate still to fix transparently
  before launch. Test coins have no monetary value.
- Abuse controls: per-IP endpoint rate budgets in node and nginx;
  volumetric DDoS is infrastructure, not protocol — see
  `docs/DDOS-HARDENING.md`.
