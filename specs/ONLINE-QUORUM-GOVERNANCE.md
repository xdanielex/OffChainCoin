# Online quorum redemption and governance

Status: implemented (`node/app/node.py`, `node/app/governance.py`,
wallet `Online.kt`/`QuorumLogic.kt`). Field-tested live on three
AWS validators (epoch 5, 23 Dec 2026); on 25 Dec node 2 was
excluded (epoch 6) and node 1 excluded (epoch 7) by governance,
their AWS instances terminated, and node 0 continues alone
(quorum 1, t3.small, DuckDNS updated to <node0 public IPv4, not published>, QR Verify
field-tested). Exclusion must precede shutdown or quorum keeps
requiring the departed validators. Matches code and tests
(`node/tests/test_multinode.py`, `test_governance_cli.py`,
`test_node.py`, wallet QuorumLogic checks).

## Bootstrap and validator table

- Wallet bootstrap slots (up to 4 HTTPS base URLs, no path) plus
  learned active validator URLs persisted by the wallet, plus the
  pinned genesis-anchor URL last. Candidates: user slots first, then
  learned URLs, then the anchor, deduplicated.
- `GET /servers` returns a **signed envelope**: active validators
  (name, URL, fingerprint, sign/KEM public keys, registered operator
  payment key + its fingerprint), `quorum_size`, `quorum_policy`
  (`all_if_n_le_3_else_majority`), `membership_epoch`,
  `issued_at`/`expires_at` (1 h TTL), `core_b64` (the exact signed
  core bytes), `signer_fp` and a PQ `signature` over
  `OCCPQ_SERVERS_V1|<core bytes>`. The node caches the signed table
  60 s per membership content so the endpoint is not a signing
  amplifier.
- **Anchoring.** The wallet pins the genesis validator
  (node 0, fingerprint `a29372c93c6e8da15f3947a7f748cb57` and its
  `sign_pk`) in the signed release. It reads values only from the
  signed core and accepts the table only when: the signature
  verifies; the signer is a table member and is the pinned anchor
  (exact `sign_pk`) or a validator learned from an earlier anchored
  table (exact learned `sign_pk`, continuity if the anchor is later
  excluded); every fingerprint equals `SHA512(sign_pk)[:32]` with
  exact key sizes; the table is fresh (TTL window, 5 min skew);
  `quorum_size`/`quorum_policy` match client policy; the epoch does
  not roll back below the highest seen; and a same-epoch table
  carries the identical validator set. Unsigned tables are rejected
  (no downgrade), the next candidate is tried, and after a valid
  table the learned cache (epoch, URL, KEM + sign keys) is updated.
  A lying first-contact bootstrap cannot invent a validator set
  without the anchor secret key; residual risk is replay of a
  genuine table within its TTL. Fresh wallets after a hypothetical
  anchor exclusion fail closed until a release pins the new anchor
  set. Node bootstrap-sync and the governance CLI verify the same
  envelope (anchor, DB-known validators, or own identity;
  `OCC_ANCHOR_FP`/`OCC_ANCHOR_SIGN_PK_B64` override for other
  networks).

## Quorum redemption (Verify)

- Quorum: all validators if N≤3, otherwise a random strict majority
  `floor(N/2)+1` (SecureRandom). The wallet rejects a server-declared
  `quorum_size` that differs from client policy. No single-node
  fallback when N>1; legacy `POST /riscatta` answers
  `quorum_required` unless exactly one validator is active.
- The attempt (request UUID, participant fingerprints, coin ids,
  canonical hash) is persisted in the wallet before contacting any
  validator. Canonical hash:
  `SHA512("OCCPQ_PREPARE_V2|requestId|sortedParticipants|payload")`
  over `id//oldSeed//SHA512(newSeed)` lines.
- `POST /prepare` (multipart ZIP with coins.txt) goes to **every**
  quorum member: each validates participants ⊆ active set, quorum
  size, canonical hash, coin status/fingerprint, and durably reserves
  the coins (24 h preparation TTL). `POST /commit` goes to one
  coordinator, which verifies every member prepared the same request
  before ordering local commits (`/internal/commit`, PQ-signed);
  non-quorum validators converge via durable outbox replica
  (`/internal/replicate`, monotone coin versions, never regression).
- Idempotency: same request id + same payload retries safely on the
  same quorum; coordinator may change on retryable errors, the
  participant set may not. Same payload after rotation converges as
  `already_committed`. True double spend (same old seed, different
  new fingerprint) is rejected
  `seed_mismatch_or_already_redeemed` on every validator.
- Pending coins become valid only on a coherent signed receipt for
  that exact attempt. Definitive rejection removes the coin from
  pending (mixed batches retry the remainder); transient failure
  keeps pending + attempt.
- **Stale quorum recovery:** Verify always downloads a fresh table.
  If a persisted attempt names an excluded participant, a changed
  URL, or a wrong quorum size, the wallet best-effort aborts old
  reservations (`POST /abort` releases + tombstones; committed
  preparations are never undone), invalidates the attempt and
  retries the same pending coins under a new request/quorum.
  Membership errors (`unknown_participant`, `bad_quorum_size`,
  `bad_quorum`, `self_not_in_quorum`, `preparation_aborted`) follow
  the same bounded path. Pending coins are never removed merely
  because membership changed.
- This is quorum intersection with honest validators, **not BFT**:
  a malicious quorum majority is out of scope for now.

## Governance

Operator commands for installation, join, proposals, yes/no voting,
endowment, payment-key registration, distributed issuance,
exclusion/rejoin, recovery, email, backup and cleanup are in
[`docs/OPERATOR-RUNBOOK.md`](../docs/OPERATOR-RUNBOOK.md).

All governance messages are PQ-signed
(`OCCPQ_GOVERNANCE_V1|path|canonicalJSON`), carry a voter snapshot
taken at proposal creation and a 7-day expiry, and gossip between
active validators through the durable outbox. Operators are notified
by email (voter-snapshot members only, once per proposal plus a 24 h
reminder, deduplicated; the email never votes and contains no seeds
or secret keys).

- **Join / exclude: simple majority** of eligible voters. The
  exclusion target is not in the voter snapshot and cannot vote on
  itself. No node is immune, including node 0. Membership changes
  increment `membership_epoch` and gossip a signed snapshot.
- **First acceptance endowment:** an accepted node automatically
  receives 1,000 coins, reserved id range, sealed to the operator
  payment key registered in its join payload, retrievable only by a
  request signed by the candidate node identity. **Rejoin after
  exclusion receives endowment 0** — never a second endowment.
- **Operator payment-key registry:** each operator registers a
  payment public key signed by their node identity
  (`register-payment-key`); it gossips and appears in `/servers`.
  Issuance is refused while any active node lacks a registered key.
- **Issuance (`add_coins`): two-thirds** of the snapshot. The
  proposal states a requested amount split in equal floor shares
  among **all** active nodes; the indivisible remainder is **not
  issued** (10 among 3 → 9 issued, 3 each, 1 unissued; no node-0 or
  proposer privilege). Requested/issued/remainder are explicit in
  proposal, CLI output and email.
- **Self-generated shares:** the proposer creates only a `preparing`
  draft (snapshot, reserved id range, allocations, payment-key
  fingerprints — no seeds, no coin fingerprints). Each operator runs
  `prepare-share` on their own node: seeds are generated locally,
  the share is sealed to their registered payment key, and only
  signed fingerprints bound to draft/node/range/payment key are
  submitted. Identical resubmission is idempotent; conflicting,
  substituted, wrong-range or changed-snapshot shares are rejected.
  Voting is blocked (`shares_incomplete`) until all shares are
  prepared; the proposal then opens. Expiry releases the reserved
  range. Legacy proposer-generated issuance is disabled for new
  proposals (migration safety only), because a proposer who
  generates every share knows other operators' seeds.
- Coin id/fingerprint overlap with the registry, open proposals or
  prepared shares is rejected; ids are never reused.

## Endpoint cost / abuse controls

Per-IP rate budgets (node + nginx, see `docs/DDOS-HARDENING.md`):
PQ-signing endpoints (`/handshake`, `/avvia_riscatto`) and governance
verification are the expensive operations and get the tightest
limits. Application-layer guards do not absorb volumetric floods.

## Client recognition online (Key Attestation, v30)

A cloned app with its own servers cannot spend on this network:
coins are registry id+fingerprint pairs, so clone-issued coins are
`unknown_coin` here; and Bluetooth HELLO pins the release signer
(see BLUETOOTH-PROTOCOL.md). But an HTTP caller *claiming* a signer
digest proves nothing, so online recognition uses Android Key
Attestation, bound to redemption:

1. `POST /attest/challenge` → 32-byte server nonce (5 min, single use).
2. Phone generates an EC key in AndroidKeyStore with that
   attestation challenge; `POST /attest/verify` sends the
   certificate chain + leaf-key signature over
   `OCC-ATTEST/1|nonce|package|signerSha256`.
3. Validator verifies a signature path from the attestation leaf to
   an operator-configured Google hardware-attestation root
   (`OCC_ATTEST_ROOT_PEM`, not bundled; presented order, duplicates,
   root inclusion and issuer-DN encoding variants in legacy factory
   chains are tolerated — signatures, canonical DN preference and
   certificate validity decide), extension challenge == nonce,
   security level TEE/
   StrongBox (software rejected unless `OCC_ATTEST_ALLOW_SOFTWARE=1`
   for tests), `attestationApplicationId` package ==
   `dev.offchaincoin.pqdemo` and signer digest == pinned release
   `653c22c86689805b30a255ce058c84b7b339e34d3326475dcf0a9d8fd4da60b6`.
4. Validator issues a 10-minute HMAC token bound to the attested
   key fingerprint. `/prepare`, `/commit`, `/riscatta` then require
   token + per-request leaf-key signature over
   `OCC-ATTEST-REQ/1|path|requestId|canonicalHash`.

Enforcement is operator-controlled (`OCC_REQUIRE_ATTESTATION=1`)
because attestation support varies by phone (some devices offer
only software attestation or broken chains); when on, missing root
or failed attestation fails closed (`attestation_required`).
**Live state: enforced on all three validators on 24 Dec 2026;
node 0 alone (epoch 7) since 25 Dec.**
The Google root bundle is installed on node 0 (and was on 1/2), both field
phones passed the online diagnostic against every node, and a
1-coin QR Verify succeeded after enforcement was enabled on
node 0, then node 1, then node 2 (total supply unchanged, 3,018).
A differently signed app therefore cannot redeem genuine coins
online, and clone-issued coins are rejected by the registry
regardless. Remaining limits: follow Google root rotation,
revocation status is not yet checked automatically, and phones
without usable TEE/StrongBox attestation cannot redeem.


## Recovery (`replace_lost`)

Two-thirds governance recovery for lost seeds. Draft partitions the
current valid registry exactly into exempt ids (proved held elsewhere
by id+SHA-512 fingerprint proof, no seeds) and revoked ids (lost
complement), bound to valid-snapshot hash/count, active snapshot,
recipient payment fingerprint, preparer node, replacement range and
unique incident id. Snapshot coins are recovery-locked against
prepare/commit/legacy while preparing/open. Replacement seeds are
generated only on the recipient operator node, sealed to the
registered recipient payment key; fingerprints only are submitted.
Execution revalidates everything, marks revoked coins
`status='revoked'` (version+1, fingerprint tombstone), inserts the
equal replacement count and asserts valid supply unchanged.
Proposal/share/executed event gossip to all nodes; revoked coins are
rejected everywhere. Incident ids are single-use and overlapping
recoveries are rejected, preventing double recovery. See
`docs/RECOVERY-REPLACE-LOST.md`.

## Online KEM sealing

`/prepare` carries `sealed_payload` (OCCPQKEM1 envelope loop-KEM
sealed to that validator's `kem_pk`); `/commit`, `/abort`,
`/internal/*` and `/governance/*` carry `sealed_b64` with clear
routing fields (`request_id`, `canonical_hash`, `participants`)
that must match the sealed inner object, so attestation and
negative-Verify cooldown run before decapsulation. Legacy
plaintext is rejected unless `OCC_ALLOW_LEGACY_PLAINTEXT=1`
(explicit migration window only, flag off in production).
`GET /time` returns a PQ-signed validator timestamp for the
wallet reclaim clock. Definitive Verify rejections cool down the
attestation key fingerprint 2/4/8/16 minutes, fifth 24 hours,
success resets; cooldown answers `429 verify_cooldown`.
