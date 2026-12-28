# OffChainCoin PQ — Validator Node 0 (test package)

One package Daniele runs on a VPS (Oracle Always Free ARM Ubuntu or x86_64).
It installs dependencies, builds the native PQ library, creates the SQLite
registry/database, generates the node PQ identity (Structured-Lattice-Sign +
loop KEM), configures a systemd service, and serves the app endpoints.
**Demo/test only**: primitives unaudited, loop KEM is NOT called post-quantum,
test coins, no real issuance/value. The privately distributed node
package contains the secret native primitive sources: never publish
that package. This repository copy contains node/app sources only,
with `native/` holding just a README. Current live state (25 Dec
2026): v40, node 0 alone at membership epoch 7 (t3.small, DuckDNS
`offchaincoin-node0.duckdns.org`), nodes 1/2 excluded by governance
and terminated; online payloads loop-KEM sealed since v38,
attestation enforced.

## Install on the VPS (verbatim)

Copy the tar.gz to the VPS, then:

```bash
tar xzf offchaincoin-pq-node0.tar.gz
cd offchaincoin-pq-node0
sudo bash install.sh --public-url https://YOUR-SUBDOMAIN
curl http://127.0.0.1:8790/health
curl http://127.0.0.1:8790/servers
sudo systemctl status offchaincoin-pq-node
```

Re-running `install.sh` is safe: identity, database and admin token are kept,
as are the attestation drop-in and Google root bundle (below).
Extract from the home directory, restart after installing, and
check health:

```bash
cd ~
rm -rf ~/offchaincoin-pq-node0
tar -xzf ~/offchaincoin-pq-node0.tar.gz
cd ~/offchaincoin-pq-node0
sudo bash install.sh --node-name NODE_NAME --public-url https://YOUR-SUBDOMAIN
sudo systemctl restart offchaincoin-pq-node
curl http://127.0.0.1:8790/health
```

A candidate joining an existing network adds
`--bootstrap-url https://<existing-validator>`.

**Attestation (required, enforced live).** Install the Google
root bundle and systemd drop-in, prove both test phones, then
enforce — full commands and rollback in
`docs/OPERATOR-RUNBOOK.md` §18:

```bash
# 1) roots (verify legacy RSA + CA1 fingerprints, see runbook)
curl -s https://android.googleapis.com/attestation/root -o /tmp/google-roots.json
# ... build /tmp/google-attestation-roots.pem per runbook §18.1 ...
sudo install -o occpq -g occpq -m 644 /tmp/google-attestation-roots.pem /opt/offchaincoin-pq/data/google-attestation-roots.pem
sudo mkdir -p /etc/systemd/system/offchaincoin-pq-node.service.d
printf '[Service]\nEnvironment=OCC_ATTEST_ROOT_PEM=/opt/offchaincoin-pq/data/google-attestation-roots.pem\nEnvironment=OCC_REQUIRE_ATTESTATION=0\n' | sudo tee /etc/systemd/system/offchaincoin-pq-node.service.d/attestation.conf
sudo systemctl daemon-reload && sudo systemctl restart offchaincoin-pq-node
curl http://127.0.0.1:8790/health
# 2) both phones: Attestation check -> self-test TEE verified,
#    Bootstrap = this node -> Check online attestation OK
# 3) enforce, one node at a time, Verify 1 coin after each:
sudo sed -i 's/OCC_REQUIRE_ATTESTATION=0/OCC_REQUIRE_ATTESTATION=1/' /etc/systemd/system/offchaincoin-pq-node.service.d/attestation.conf
sudo systemctl daemon-reload && sudo systemctl restart offchaincoin-pq-node
curl http://127.0.0.1:8790/health
# rollback: same sed back to =0, daemon-reload, restart
```

Wallet menu *Attestation check*: *Run self-test on this phone*
verifies the phone's own TEE/StrongBox evidence locally (as a
Bluetooth peer would); *Check online attestation (bootstrap
server)* proves the phone against the configured validator.
Operators run both on both test phones against every node
before enforcing; users run the self-test when Bluetooth
refuses a transfer.

HTTPS: install nginx + certbot, adapt `deploy/nginx.conf.example`
(per-endpoint rate limits, timeouts, `/servers` micro-cache;
see `docs/DDOS-HARDENING.md` in the repo root). The node itself
enforces per-IP endpoint budgets (`OCC_RATE_*_PER_MIN`, 429 +
Retry-After): sign/governance 30/min, redeem 60, read 120,
internal 300, admin 10.
(installed to `/opt/offchaincoin-pq/deploy/`), open **80/443 only**
(ufw + Oracle VCN Security List). Node port 8790 binds 127.0.0.1 only.

App: put `https://YOUR-SUBDOMAIN` (no path) in Bootstrap settings, then
Verify turns pending coins valid.

## Issue / register test coins (on VPS)

```bash
export OCC_ADMIN_TOKEN=$(sudo cat /opt/offchaincoin-pq/data/admin-token)
python3 /opt/offchaincoin-pq/app/admin.py issue 1000 100 /root/coins.txt
python3 /opt/offchaincoin-pq/app/admin.py status
```

`issue START COUNT OUTFILE` writes the issuance `coins.txt` (id//seed,
chmod 600, bearer file: private channel to the phone, delete extra
copies); app v20+ Import Coin loads it as pending, Verify rotates it
valid. Without OUTFILE it prints the JSON response instead;
`register ID SEED` registers an existing demo coin by SHA-512 fingerprint.

Complete install-to-cleanup sequence:
[`docs/OPERATOR-RUNBOOK.md`](../docs/OPERATOR-RUNBOOK.md).

## Governance CLI (join / vote / endowment / register-payment-key / add-coins / prepare-share / exclude)

Run on the node itself; it signs with the local node identity and never
prints secret keys, seeds or the sealed endowment contents. Defaults come
from `node.env`: `join`/`endowment` go to `OCC_BOOTSTRAP_URL`,
`vote`/`proposals` to this node's `OCC_PUBLIC_URL` (`--to URL` overrides).

Candidate node, after saving/sharing the public key from the app's
**My Payment Key** screen to `~/payment-key.txt` on the candidate:

```bash
sudo python3 /opt/offchaincoin-pq/app/governance.py identity
sudo python3 /opt/offchaincoin-pq/app/governance.py join \
  --payment-key-file ~/payment-key.txt
# note the printed proposal_id
```

Existing validator(s), each voting with their own local identity:

```bash
sudo python3 /opt/offchaincoin-pq/app/governance.py proposals
sudo python3 /opt/offchaincoin-pq/app/governance.py vote \
  --proposal-id PROPOSAL_ID --approve
```

Accepted candidate retrieves its automatic 1,000-coin endowment as an
app-importable sealed file (opens only with that payment key in the app's
**Import Coin**; copy it privately to the phone):

```bash
sudo python3 /opt/offchaincoin-pq/app/governance.py endowment \
  --out ~/offchaincoin-sealed.zip
sudo chown ubuntu:ubuntu ~/offchaincoin-sealed.zip
chmod 600 ~/offchaincoin-sealed.zip
```

Register each operator payment public key first (join already
carries it for joining nodes; the genesis/first node and key changes
use this signed, gossiped registration):

```bash
sudo python3 /opt/offchaincoin-pq/app/governance.py register-payment-key \
  --payment-key-file ~/payment-key.txt
```

Propose issuing new coins (two-thirds of eligible voters).
**Self-generated distributed issuance:** `add-coins` creates only a
draft/intent (status `preparing`): requested amount split in equal
floor shares among **all active nodes**, indivisible remainder
**not issued** — requesting 10 with 3 active nodes issues 9 total,
3 per node, 1 unissued, with no privileged node. The proposer
generates **no seeds** and submits **no coin fingerprints**, so it
can never know or spend another operator's share. Every operator
then runs `prepare-share` on their **own node**: seeds are generated
locally there, sealed to that operator's registered payment public
key, and only signed id + SHA-512 fingerprints bound to draft id,
node, exact range and payment-key fingerprint are submitted.
Duplicate/conflicting/substituted shares are rejected; voting opens
only when every share is prepared, then two-thirds executes.
Missing share, snapshot change or expiry leaves coins unissued and
releases the reserved id range after expiry. Legacy
proposer-generated proposals are disabled for new proposals.
**Do not import a share file until proposal status is `executed`**:

```bash
# proposer node: draft only, no share files
sudo python3 /opt/offchaincoin-pq/app/governance.py add-coins \
  --amount 10 --reason "validator operating costs"
# note proposal_id; then EVERY operator on their OWN node:
sudo python3 /opt/offchaincoin-pq/app/governance.py prepare-share \
  --proposal-id PROPOSAL_ID --out ~/add-coins-share.zip
sudo chown ubuntu:ubuntu ~/add-coins-share.zip
chmod 600 ~/add-coins-share.zip
# after all shares prepared, voters approve (two-thirds):
sudo python3 /opt/offchaincoin-pq/app/governance.py proposals
sudo python3 /opt/offchaincoin-pq/app/governance.py vote \
  --proposal-id PROPOSAL_ID --approve
```

Propose excluding an active node (majority of the other nodes; the
target cannot vote on itself). The CLI refuses self-exclusion unless
`--allow-self` is passed explicitly:

```bash
sudo python3 /opt/offchaincoin-pq/app/governance.py exclude \
  --target NODE_FINGERPRINT --reason "node offline"
```

### Email notification when a vote is needed

Optional, per node. Fill `/opt/offchaincoin-pq/data/notify.env`
(chmod 600, preserved across reinstalls, loaded by systemd) **on the
node only** — never put real values in chat, git or this README:

```bash
sudo nano /opt/offchaincoin-pq/data/notify.env
# OCC_OPERATOR_EMAIL=operator@example.org
# OCC_SMTP_HOST=smtp.example.org
# OCC_SMTP_PORT=587
# OCC_SMTP_USER=...
# OCC_SMTP_PASSWORD=...
# OCC_SMTP_FROM=offchaincoin@example.org
# OCC_SMTP_TLS=starttls        # starttls | ssl | none
# OCC_NOTIFY_REMINDER_HOURS=24
sudo systemctl restart offchaincoin-pq-node
```

The node emails the operator once per proposal (for add-coins first
to prepare their own share, then again when voting opens), plus one
reminder before expiry, only if this node is in the voter snapshot
and has not voted yet. The email carries type, proposal id, votes needed,
deadline and reason — no seeds, secret keys or payment public keys —
and never votes automatically. Delivery is queued in SQLite with
dedupe and retry, including proposals learned via gossip.

Diagnostic only (no coins): if a sealed endowment fails app import
with `sealed file authentication failed`, seal five marker files to
the same payment public key and import each in the app. Marker files
showing `diagnostic test seal OK: authentication passed, no coins in
this file` prove server encapsulation decapsulates on the phone, so
the endowment ciphertext itself is the problem; marker files failing
authentication prove a systematic server-encap → app-decap problem.

```bash
sudo python3 /opt/offchaincoin-pq/app/governance.py test-seal \
  --payment-key-file ~/payment-key.txt --count 5 --out-dir ~/test-seals
sudo chown -R ubuntu:ubuntu ~/test-seals
```

## Endpoints (app client spec)

- `GET /servers` — **signed** active-validator table (v41): PQ keys,
  `quorum_size`, `quorum_policy` (all if N<=3, else random majority),
  `membership_epoch`, `issued_at`/`expires_at` (1 h TTL), `core_b64`,
  `signer_fp`, `signature` (`OCCPQ_SERVERS_V1`). Wallet/node/CLI
  accept it only from the pinned genesis anchor or a previously
  learned validator; unsigned tables are rejected. Other networks:
  set `OCC_ANCHOR_FP` + `OCC_ANCHOR_SIGN_PK_B64`. Deploy node before
  wallet v41 (old wallets ignore the extra fields).
- `POST /handshake` — signed node identity + nonce
- `POST /prepare` — same request to every quorum member: durable
  reservation, canonical SHA-512 hash, coin versions, definitive
  per-coin rejection errors
- `POST /commit` — one coordinator verifies all participants prepared
  the same request, then PQ-signed `/internal/commit` to each; OK only
  if the whole quorum committed; retry same request/quorum idempotent
- `POST /internal/status|commit|replicate|governance` — PQ-signed
  node-to-node only; durable outbox replica with retry, monotone versions
- `POST /riscatta` — legacy single-node only; `quorum_required` if >1 node
- `POST /governance/propose` + `/governance/prepare-share` +
  `/governance/vote` — join/exclude majority, `add_coins` draft then
  self-generated signed shares then 2/3 vote, voter snapshot, 7-day
  expiry, excluded node cannot vote on itself, repeat proposals need
  a fresh `nonce`; reserved ids/fingerprints and substituted shares
  are rejected.
- `POST /abort` — release quorum reservations for an attempt made
  stale by membership change; committed preparations are never
  undone and already-rotated coins converge as already-committed on
  a fresh-quorum retry. Signed `POST /governance/next-coin-id` (active validators
  only) returns the next available coin id. Accepted join gets
  automatic 1,000-coin endowment once (rejoin: zero), sealed with loop KEM
  to the operator `payment_kem_pk` in the join payload, retrievable via
  signed `POST /governance/endowment`; seeds never exposed in clear.
- New node: install with `--bootstrap-url https://node0...` so it seeds
  known validators before acceptance and can verify signed gossip.
- `POST /admin/issue`, `/admin/register` — admin token, local only
  (nginx denies `/admin/`; forwarded non-loopback rejected)
- `GET /health`, `GET /governance/proposals`

## Data / backup

`/opt/offchaincoin-pq/data/`: `registry.db` (coins/nodes/proposals/requests),
`node-identity.json` (SECRET keys, chmod 600), `admin-token` (secret).
Back up encrypted; losing identity = new node fingerprint.

## Honest limits

Multi-node quorum prepare/commit/replica and governance gossip are
implemented and tested locally in simulation (3 nodes). Not BFT: security
rests on honest validators + quorum intersection. Registry snapshot in
governance-executed events is whole-registry (chunking is future work for
large registries). Android Key Attestation is enforced for online
redemption on the three live validators (Google root bundle
installed, challenge, chain/package/pinned-signer verification,
per-request leaf signature, `OCC_REQUIRE_ATTESTATION=1`
fail-closed; both field phones verified against every node,
1-coin QR Verify OK after each node was enforced). Bluetooth v7
likewise enforces reciprocal hardware attestation before AUTH.
Remaining limits: root rotation/revocation monitoring, phones
without TEE/StrongBox attestation excluded. Primitives unaudited;
loop KEM not called post-quantum.
