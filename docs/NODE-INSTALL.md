# Validator node installation

Tested 20–25 December 2026 on AWS EC2 (Ubuntu) with a free DuckDNS
name and Let's Encrypt. Any small Ubuntu VPS works the same;
prefer ≥2 GB RAM — the 1 GB t3.micro test nodes repeatedly
hung/OOM on 25 Dec, and node 0 was resized to t3.small (2 GB)
after nodes 1/2 were excluded by governance and terminated
(epoch 7, node 0 alone).

## 1. Name and instance

1. Create a DuckDNS subdomain, e.g. `offchaincoin-node0.duckdns.org`
   (use `www.duckdns.org`; note DuckDNS anti-flood may allow one new
   domain at a time).
2. Launch an EC2 instance: Ubuntu LTS x86_64, small type
   (t3.small / ≥2 GB recommended; t3.micro works but is fragile),
   create and download an SSH key pair (`.pem`) — keep it private,
   never send it anywhere.
3. Security group: HTTP 80 and HTTPS 443 from anywhere; SSH 22
   restricted to your own IP (`<your-ip>/32`). Do not expose the node
   port 8790: it binds 127.0.0.1 only, nginx proxies to it.
4. Point the DuckDNS name at the instance public IPv4 (update IP).
5. Wait for instance status checks to pass before SSH.

Note: EC2 Instance Connect (browser terminal) needs SSH open to AWS
addresses; if you use it temporarily, re-restrict SSH to your IP
immediately afterwards.

## 2. Install the node package

From your PC (Windows Command Prompt example):

```
scp -i offchaincoin-node0.pem offchaincoin-pq-node0.tar.gz ubuntu@offchaincoin-node0.duckdns.org:~/
ssh -i offchaincoin-node0.pem ubuntu@offchaincoin-node0.duckdns.org
```

On the server:

```
tar -xzf offchaincoin-pq-node0.tar.gz
cd offchaincoin-pq-node0
sudo bash install.sh --public-url https://offchaincoin-node0.duckdns.org
```

The installer compiles the native PQ library, creates the node PQ
identity and SQLite registry under `/opt/offchaincoin-pq/data/`
(identity and admin token chmod 600), installs a systemd service
`offchaincoin-pq-node` listening on 127.0.0.1:8790, and is idempotent
(re-running preserves identity, database and token; the attestation
drop-in and Google root bundle below also survive). The native
primitive sources are distributed privately, not in this repository
(see `node/native/README.md`). Extract from the home directory and
restart the service after installing:

```
cd ~
rm -rf ~/offchaincoin-pq-node0
tar -xzf ~/offchaincoin-pq-node0.tar.gz
cd ~/offchaincoin-pq-node0
sudo bash install.sh --node-name node0 --public-url https://offchaincoin-node0.duckdns.org
sudo systemctl restart offchaincoin-pq-node
curl http://127.0.0.1:8790/health
```

A candidate joining an existing network adds
`--bootstrap-url https://<existing-validator>` and its own
`--node-name`/`--public-url`.

## 3. HTTPS with nginx + certbot

```
sudo apt-get update && sudo apt-get install -y nginx certbot python3-certbot-nginx
sudo tee /etc/nginx/sites-available/offchaincoin > /dev/null <<'EOF'
server {
    listen 80;
    server_name offchaincoin-node0.duckdns.org;
    location / {
        proxy_pass http://127.0.0.1:8790;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
EOF
sudo ln -sf /etc/nginx/sites-available/offchaincoin /etc/nginx/sites-enabled/offchaincoin
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d offchaincoin-node0.duckdns.org
curl https://offchaincoin-node0.duckdns.org/health
curl https://offchaincoin-node0.duckdns.org/servers
```

For production, replace the minimal server block with
`node/deploy/nginx.conf.example` (per-endpoint `limit_req`/
`limit_conn`, timeouts, `/servers` micro-cache, `/admin/` denied;
zone directives belong in the `http {}` context, e.g.
`/etc/nginx/conf.d/`) and read `docs/DDOS-HARDENING.md` — including
why volumetric floods need upstream mitigation and why DuckDNS
cannot be put behind Cloudflare.

## 3b. Attestation roots, drop-in and enforcement (required)

Online redemption requires Android Key Attestation, enforced
fail-closed. Full staged procedure with rollback:
[`OPERATOR-RUNBOOK.md`](OPERATOR-RUNBOOK.md) §18. In short, on
every node:

1. Download the Google root bundle
   (`https://android.googleapis.com/attestation/root`), verify the
   legacy RSA + CA1 fingerprints are present, install it as
   `/opt/offchaincoin-pq/data/google-attestation-roots.pem`.
2. Create the systemd drop-in
   `/etc/systemd/system/offchaincoin-pq-node.service.d/attestation.conf`
   with `OCC_ATTEST_ROOT_PEM=...` and
   `OCC_REQUIRE_ATTESTATION=0`, `daemon-reload`, restart, health OK.
3. On both test phones: menu *Attestation check* → *Run self-test
   on this phone* (expected TEE verified), point Bootstrap
   settings at this node, *Check online attestation* (expected
   OK). Repeat against every validator.
4. Flip the drop-in to `OCC_REQUIRE_ATTESTATION=1` one node at a
   time, restart, health OK, then a 1-coin QR import + Verify
   must succeed before enforcing the next node. Rollback is the
   same edit back to `=0` plus restart.

Do not skip this: a node left at `=0` accepts unattested
redemption, and a node enforced without roots rejects everyone.

## 4. Issue coins

```
sudo OCC_ADMIN_TOKEN=$(sudo cat /opt/offchaincoin-pq/data/admin-token) \
  python3 /opt/offchaincoin-pq/app/admin.py issue 1 1000 ~/coins.txt
```

`issue START COUNT OUTFILE` writes the bearer issuance file
(`id//seed` per line, chmod 600) without printing seeds. Download it
over scp, import it in the app (Import Coin → pending → Verify, or
automatic validation when connected), then delete every copy of the
file: after rotation it is worthless, deletion is hygiene.

App bootstrap: wallet v41 pins node 0 as genesis anchor and tries
`https://offchaincoin-node0.duckdns.org` automatically last; only an
anchor-signed (or learned-validator-signed) `/servers` table is
accepted. Deploy order for v41: update the node first, check
`curl https://offchaincoin-node0.duckdns.org/servers` shows
`core_b64`/`signer_fp`/`signature`, then install wallet v41.

## 5. Backup (do this before anything else)

Losing the instance without a backup loses node identity, registry
and admin token.

```
sudo systemctl stop offchaincoin-pq-node
sudo tar -czf ~/node0-backup.tar.gz -C /opt/offchaincoin-pq data node.env
sudo systemctl start offchaincoin-pq-node
curl https://offchaincoin-node0.duckdns.org/health
sudo chown ubuntu:ubuntu ~/node0-backup.tar.gz
chmod 600 ~/node0-backup.tar.gz
openssl enc -aes-256-cbc -salt -pbkdf2 -iter 200000 \
  -in ~/node0-backup.tar.gz -out ~/node0-backup.enc
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
  -in ~/node0-backup.enc | tar -tzf -
```

Verify the listing contains `data/node-identity.json`,
`data/registry.db`, `data/admin-token`, `node.env`; only then remove
the unencrypted tar. Download the `.enc` file, keep a second offline
copy with the `.pem` key, password stored separately, never in chat.

## 6. Governance (multi-node)

Complete operator commands are consolidated in
[`OPERATOR-RUNBOOK.md`](OPERATOR-RUNBOOK.md).

Nodes join and exclude by signed majority proposals; `add_coins`
issuance needs two-thirds. Proposals gossip between active nodes,
carry a voter snapshot and 7-day expiry, and operators can be
notified by email when their vote is needed (see `node/README.md`).
Multi-node quorum validation (prepare on every quorum member,
commit through one coordinator, durable outbox replica) is
implemented and field-tested with three live nodes; nodes 1/2
were excluded by governance and terminated 25 Dec 2026, leaving
node 0 alone (epoch 7, quorum 1) — see OPERATOR-RUNBOOK §20.

**Distributed issuance** (decided 2026-12-22): requested amount is
split in equal floor shares among all active nodes; the indivisible
remainder is not issued (10 requested among 3 nodes issues 9, 3
each, 1 unissued), with no node-0/founder privilege. The proposer
creates only a draft; every operator then runs `prepare-share` on
their own node, generating seeds locally and submitting only signed
fingerprints — the proposer never knows other operators' seeds.
Each operator registers a payment public key
(`register-payment-key`, signed by the node identity and gossiped;
join already carries it), and each share is sealed to that
operator's key. Full commands: `node/README.md`.

**Wallet bootstrap/membership resilience:** the app persists learned
active validator URLs and the highest `membership_epoch` seen, tries
user bootstrap slots plus learned URLs, and rejects a stale table
with lower epoch (e.g. from an excluded bootstrap) before trying the
next candidate. A persisted quorum attempt containing an excluded
participant is aborted best-effort and replaced by a fresh
request/quorum without removing pending coins; already-rotated
coins converge as already-committed. If every known bootstrap is
excluded/down, Verify says so in English and the user enters a
current validator in Bootstrap server settings. Since v41 the
server table is signed and anchored to the pinned genesis validator
(see above); unsigned tables are rejected.

Strategy: after governance tests, keep only node 0 running, others
rejoin one by one at launch as communities, campuses and merchants
become validators.
