# DDoS hardening — what is implemented, what is not

DDoS defence is infrastructure, not protocol. The protocol's duty is
to not amplify: no unauthenticated request may trigger unbounded CPU,
memory, disk or outbound traffic. Everything below is layered on top
of that. **A volumetric flood that saturates a t3.micro's link or
CPU credits cannot be solved on the instance itself** — packets must
be dropped upstream (AWS Shield / Cloudflare) before they arrive.

## Threat model for a validator

| Attack | Cost driver | Defence layer |
|---|---|---|
| `/handshake`, `/avvia_riscatto` flood | PQ signature per request (~tens of ms) | per-IP rate budget (node + nginx), tightest class |
| Governance spam | PQ verify per request | per-IP rate budget, signed payloads only |
| `/prepare`/`/commit` flood | registry writes, signed receipts | per-IP rate budget, body/zip/batch caps |
| `/servers` flood | bandwidth (public keys ~7 KB/response) | rate budget + nginx 2 s micro-cache |
| Slow-loris | held sockets/threads | nginx + node socket timeouts, conn limit |
| Oversized body / zip bomb | memory/disk | body caps (4 MB multipart, 2 MB JSON), zip entry + 2 MB coins.txt cap, 10k coin batch cap |
| Volumetric (SYN/UDP/amplification) | link saturation | **upstream only**: Shield/Cloudflare, security groups |
| Cost exhaustion | AWS credits/bandwidth billing | budgets + alarms (below), shut down test nodes |

## Implemented in the node (application layer)

Per-IP, per-endpoint-class budgets per minute, env-tunable
(`OCC_RATE_*_PER_MIN`), returning `429` + `Retry-After`:

- `sign` 30 — `/handshake`, `/avvia_riscatto` (PQ signing)
- `governance` 30 — `/governance/*` (PQ verification)
- `redeem` 60 — `/prepare`, `/commit`, `/abort`, `/riscatta`
- `read` 120 — `/servers`, `/health`, `/governance/proposals`
- `internal` 300 — `/internal/*` (PQ-signed node-to-node)
- `admin` 10 — `/admin/*` (also local-only + token)

Plus global per-class budgets (`OCC_GLOBAL_RATE_*_PER_MIN`:
sign/governance 120, redeem 300, read 600, internal 180, admin 60)
because per-IP budgets alone do not stop rotating-IP PQ-signing
saturation (live CPU incident 2026-12-24: node1 12h19 CPU/22h,
health timeout). Rate table is O(1) amortised after its 10,000-key
cap (previously every request scanned all keys, ~0.9 ms/request
measured). Bounded PQ concurrency with a priority quorum/governance lane,
bounded KEM/attestation lanes, HTTP concurrency 16 with an
8 MiB in-flight body budget (`503 body_budget_busy`, v40), internal PQ verify outside the global lock, SQLite WAL so
`/health` readers do not block behind writers, health DB timeout
with cached epoch/degraded flag, direct-loopback health exempt from
rate limiting, worker error backoff with jitter, watchdog health
poll + systemd `WatchdogSec=90`/`CPUQuota`, and since v40
`MemoryHigh=320M`/`MemoryMax=448M`/`TasksMax=64`,
`MALLOC_ARENA_MAX=2` and a 512 MB swapfile if none exists.
Signed `/time` is cached 5 s; sealed-payload ChaCha20 uses
OpenSSL EVP (~2 ms/MB vs 2.3 s/MB pure Python).
`X-Real-IP` trusted only from a loopback peer (nginx overwrites it);
body caps per class with negative/invalid `Content-Length` refused;
10 s socket timeout. Covered by `node/tests/test_node.py` and
`node/tests/test_cpu_guards.py` (rotating-IP flood, unreachable
peer + dead SMTP idle CPU, health under flood).

Caveat: per-IP budgets are shared behind NAT/CGNAT and behind a CDN
edge unless real-IP restoration is configured (below). Budgets are
deliberately generous for a wallet (a Verify is a handful of
requests) and exist to cap CPU burn, not to shape normal traffic.

## Implemented in the nginx example

`node/deploy/nginx.conf.example`: `limit_req` zones mirroring the
node classes, `limit_conn` 20/IP, header/body/send timeouts,
`client_max_body_size 4m`, `/servers` 2 s `proxy_cache` micro-cache
with lock (membership visible ≤ ~2 s late; wallet stale-quorum
recovery covers the window), `/admin/` denied at the proxy.
`node/deploy/fail2ban/` has a jail+filter example banning IPs that
repeatedly hit 429/403 in the nginx access log — defence in depth,
optional, tune `maxretry` so shared-NAT users are not locked out.

## Upstream options (decision before launch, not yet enabled)

- **AWS Shield Standard** is automatic and free on EC2: absorbs
  common L3/L4 floods. It does not do L7 rate limiting and does not
  protect the bandwidth bill from a large application-layer flood.
  Shield Advanced is a paid add-on — not justified at this scale.
- **Cloudflare proxy (orange cloud)** in front of the node hostname:
  free tier gives L3/L4/L7 mitigation, rate-limiting rules and
  caching, and hides the origin IP **only if** the security group
  then accepts 80/443 from Cloudflare ranges only (otherwise the
  origin stays directly reachable). Implications:
  - DuckDNS names cannot be delegated to Cloudflare; this needs a
    real domain (planned at first contract anyway). Until then,
    DuckDNS + Shield Standard + nginx/node budgets are the stack.
  - Configure nginx `real_ip` from `CF-Connecting-IP` (Cloudflare
    ranges only) or every client shares one edge-IP rate budget.
  - TLS: use Full (strict) with the Let's Encrypt origin cert;
    certbot HTTP-01 renewal still works through the proxy, DNS-01 is
    cleaner once on a real domain.
  - Node-to-node `/internal/*` and governance gossip would also
    traverse Cloudflare if peer URLs use the proxied hostname:
    acceptable, but keep internal rate budget and signed payloads;
    consider a separate non-proxied peer hostname restricted by
    security group to validator IPs.
- **Security groups**: 80/443 public (or Cloudflare ranges only),
  SSH closed (rule removed from node0 security group 2026-12-26;
  re-add temporarily in the AWS console only for maintenance), node port 8790 loopback only.

## Cost / bandwidth alarm checklist

- [ ] AWS Budget alert at low threshold (already: `zero spesa`,
      alert > 0.01 USD) plus a monthly cap alert.
- [ ] CloudWatch alarms: `NetworkIn`/`NetworkOut` spike,
      `CPUUtilization`, `CPUCreditBalance` low (t3 burst exhaustion
      looks like a slow DDoS), `StatusCheckFailed`.
- [ ] Billing alarm on data-transfer-out; know the per-GB price
      before an incident, not during.
- [ ] Log 429 counts per endpoint (nginx access log) — a rising 429
      rate is the earliest application-layer signal.
- [ ] After merge/release tests, formally **exclude nodes 1/2 by
      governance before shutting them down** (otherwise quorum
      all-if-N<=3 blocks node 0 validation), then keep node 0 alone
      (quorum 1) so credits last to June 2027; fewer public
      endpoints, smaller attack surface.
- [ ] Incident playbook: enable Cloudflare "Under Attack" / tighten
      rate rules, restrict security group to Cloudflare ranges,
      raise `OCC_RATE_*` strictness via env, snapshot registry +
      identity before any rebuild.

## Honest limits

Rate limits slow a determined distributed attacker; they do not stop
one. The real mitigations at launch are upstream (Shield/Cloudflare),
a real domain, restricted security groups, and alarms that make a
flood visible in minutes. Test-phase nodes on DuckDNS with open SSH
are not production posture.

## Negative-Verify cooldown (v38)

Random-coin Verify loops are application-layer DDoS: definitive
rejections cool down the attestation key fingerprint
2/4/8/16 minutes, fifth failure 24 hours, success resets. The
check is one indexed DB read before decapsulation/registry work
(`429 verify_cooldown` + `Retry-After`).
