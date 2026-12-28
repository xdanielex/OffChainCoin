#!/usr/bin/env python3
"""CPU busy-loop guards: O(1) rate table, global PQ budget, bounded
workers with unreachable peer + bad SMTP, health under flood, WAL.

Live incident 2026-12-24: node1 12h19 CPU in 22h, /health timeout,
restart fixed; node2 same. Root mechanisms reproduced here:
per-IP-only budgets (rotating IPs), O(n) rate-table scan after cap,
unbounded handler/PQ concurrency, health blocked behind SQLite writer.
"""
import concurrent.futures, json, os, sqlite3, subprocess, sys, time
import urllib.error, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SB = "/tmp/occ-cpu-guards-test"; PORT = 18791
BASE = f"http://127.0.0.1:{PORT}"
subprocess.run(["rm", "-rf", SB], check=True)
subprocess.run(["bash", os.path.join(ROOT, "install.sh"), "--prefix", SB,
                "--port", str(PORT), "--skip-apt", "--no-systemd",
                "--no-firewall", "--public-url", BASE],
               check=True, stdout=subprocess.DEVNULL)
env = dict(os.environ)
for line in open(f"{SB}/node.env"):
    k, v = line.strip().split("=", 1); env[k] = v
# Tight global sign budget so flood test is fast/deterministic.
env.update(OCC_GLOBAL_RATE_SIGN_PER_MIN="20", OCC_WATCHDOG_EXIT="0",
           OCC_OPERATOR_EMAIL="op@example.invalid",
           OCC_SMTP_HOST="127.0.0.1", OCC_SMTP_PORT="9",
           OCC_SMTP_FROM="op@example.invalid", OCC_SMTP_TLS="none")
# Unit: rate table must stay O(1) after cap with rotating IPs.
sys.path.insert(0, f"{SB}/app")
os.environ["OCC_PQ_LIB"] = env["OCC_PQ_LIB"]; os.environ["OCC_HOME"] = SB
import node as node_mod  # noqa: E402
t0 = time.time()
for i in range(15000):
    node_mod.rate_ok(f"sign:10.{i//65536}.{(i//256)%256}.{i%256}", 30)
dt = time.time() - t0
assert len(node_mod._rate) <= node_mod.RATE_TABLE_MAX, len(node_mod._rate)
assert dt < 2.0, f"rate table too slow after cap: {dt:.2f}s/15000"
print(f"rate table O(1) OK: 15000 rotating IPs in {dt:.2f}s, "
      f"keys={len(node_mod._rate)}")
# v40 resource bounds: fast ChaCha (OpenSSL EVP; pure Python was
# 2.3 s/MB) with identical output, bounded lanes/body budget.
t0=time.time(); out=node_mod.chacha20(b"k"*32,b"n"*12,b"z"*1000000)
assert time.time()-t0 < 0.5, "chacha too slow"
assert out[:4].hex()=="f4854428", out[:4].hex()
assert node_mod._body_sem._value==8
print("v40 chacha/body-budget bounds OK")

proc = None

def req(path, obj=None, headers=None, timeout=5):
    data = json.dumps(obj).encode() if obj is not None else None
    r = urllib.request.Request(BASE + path, data=data,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def cpu_ticks(pid):
    f = open(f"/proc/{pid}/stat").read().split()
    return int(f[13]) + int(f[14])

try:
    # Insert pending retries before start so workers pick them up on
    # their first cycle (external inserts otherwise wait one poll).
    c = sqlite3.connect(f"{SB}/data/registry.db")
    ident0 = json.load(open(f"{SB}/data/node-public.json"))
    c.execute("INSERT INTO nodes(fingerprint,name,url,sign_pk,kem_pk,status,joined) "
              "VALUES('deadbeefdeadbeefdeadbeefdeadbeef','dead','http://127.0.0.1:9',x'00',x'00','active',0)")
    for i in range(10):
        c.execute("INSERT INTO outbox(event_id,target_fp,kind,payload,attempts,next_try,sent,created) "
                  "VALUES(?,?,?,?,0,0,0,0)",
                  (f"cpu-test-{i}", "deadbeefdeadbeefdeadbeefdeadbeef",
                   "governance", json.dumps({"kind": "governance_vote", "original": {}})))
    c.execute("INSERT INTO proposals(id,type,payload,proposer_fp,status,created,expires_at,voter_snapshot,threshold) "
              "VALUES('cpu-prop','exclude','{}',?,'open',0,9999999999,?,1)",
              (ident0["fingerprint"], json.dumps([ident0["fingerprint"]])))
    c.execute("INSERT INTO notifications(proposal_id,kind,recipient,status,attempts,next_try,created) "
              "VALUES('cpu-prop','proposal','op@example.invalid','pending',0,0,0)")
    c.commit(); c.close()
    proc = subprocess.Popen([sys.executable, f"{SB}/app/node.py"], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    for _ in range(50):
        try:
            code, health = req("/health", timeout=1)
            if code == 200: break
        except Exception: time.sleep(0.2)
    assert health["esito"] == "OK" and "outbox_worker_age_s" in health, health
    # /time signed response is cached 5s (no 46 ms sign per GET).
    c1,t1=req("/time"); c2,t2=req("/time")
    assert c1==c2==200 and t1==t2, (t1,t2)
    # WAL on.
    c = sqlite3.connect(f"{SB}/data/registry.db")
    mode = c.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal", mode
    # Flood handshake from rotating IPs (X-Real-IP via loopback proxy
    # simulation): global budget must 429 and health must stay fast.
    def flood(i):
        return req("/handshake", {},
                   {"X-Real-IP": f"203.0.{i//256}.{i%256}"}, timeout=10)[0]
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        codes = list(ex.map(flood, range(80)))
    assert 200 in codes and 429 in codes, codes
    assert codes.count(200) <= 25, codes  # global 20/min + slack
    t0 = time.time(); code, health = req("/health", timeout=3)
    assert code == 200 and time.time() - t0 < 2, (code, health)
    print(f"global sign budget OK: {codes.count(200)}x200 "
          f"{codes.count(429)}x429, health fast")

    # Idle CPU with unreachable outbox peer + dead SMTP pending.
    time.sleep(3)  # let first retries schedule backoff
    t0 = cpu_ticks(proc.pid); time.sleep(5)
    delta = cpu_ticks(proc.pid) - t0
    assert delta < 50, f"idle CPU too high with pending retries: {delta} ticks/5s"
    c = sqlite3.connect(f"{SB}/data/registry.db")
    rows = c.execute("SELECT attempts,next_try FROM outbox WHERE sent=0").fetchall()
    assert rows and all(a >= 1 and nt > time.time() for a, nt in rows), rows
    nrow = c.execute("SELECT attempts,next_try,last_error FROM notifications "
                     "WHERE proposal_id='cpu-prop'").fetchone()
    assert nrow[0] >= 1 and nrow[1] > time.time(), nrow
    c.close()
    print(f"idle CPU OK: {delta} ticks/5s, outbox/email backoff scheduled")
    print("ALL CPU GUARD TESTS PASSED")
finally:
    if proc: proc.terminate()
    try: print(proc.communicate(timeout=5)[0][-1500:])
    except Exception: proc.kill()
