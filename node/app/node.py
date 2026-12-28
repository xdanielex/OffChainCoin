#!/usr/bin/env python3
"""OffChainCoin PQ validator node. Multi-node quorum validation ported from
the original design: prepare on every quorum member, commit through one
coordinator, PQ-signed internal commit/replicate, durable outbox replica.
Demo/test only: PQ primitives unaudited, loop KEM not called post-quantum.
Stdlib only + native PQ .so."""
import base64, collections, ctypes, hashlib, hmac, io, json, os, random, re, secrets, smtplib, socket, sqlite3, ssl, struct, sys, threading, time, urllib.request, uuid, zipfile
from datetime import datetime, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pqlib import load
import attest as attest_mod

HOME=os.environ.get("OCC_HOME","/opt/offchaincoin-pq")
DATA=os.path.join(HOME,"data"); DB=os.path.join(DATA,"registry.db")
PORT=int(os.environ.get("OCC_PORT","8790")); HOST=os.environ.get("OCC_HOST","127.0.0.1")
PUBLIC_URL=os.environ.get("OCC_PUBLIC_URL","")
BOOTSTRAP_URL=os.environ.get("OCC_BOOTSTRAP_URL","")

# --- Signed, anchored /servers bootstrap (v41, 2026-12-25) ---
# The wallet pins the genesis validator (node0) fingerprint + sign_pk
# in the signed release; a validator table is accepted only when it is
# PQ-signed (domain OCCPQ_SERVERS_V1) by the pinned anchor or by a
# validator already learned from an earlier anchored table. A lying
# first-contact bootstrap therefore cannot invent a validator set: it
# would need the anchor secret key. Operators of a different network
# override the anchor with OCC_ANCHOR_FP / OCC_ANCHOR_SIGN_PK_B64.
ANCHOR_FP=os.environ.get("OCC_ANCHOR_FP","a29372c93c6e8da15f3947a7f748cb57")
ANCHOR_SIGN_PK = os.environ.get("OCC_ANCHOR_SIGN_PK_B64", (
    "ItVYqtw29kc0DYxEQPcPOzfan1S6qP0wVF4qt2T7qgwIPghe7wcE8uzM6RPqL/k+8bj1iA+m"
    "Ahb5qev56urrsv3ECRnt8v9XAiHwnfrrBl/2I/sFD1XuJBHz/pgBAOi595P/wel27zX6wBCj"
    "FMHwyhYlB0jyXeoW9nPpYBMFAfLpaRMvDJEMDxWQFrQOEBZQEt0HGAnbDakEc+tG6qYQHwUU"
    "9rUBBhab6N8B8wtd8srzDQoNDyAL3wpx+yrvKhUp6OcSHw6S77EF8xIICYAQRwhz6WvsUveA"
    "ECcGIgJAAqsVEwedEKXvG/2xFToXxg6zAoLxxhO/E+4NAQf0CkkNw+1n6p8K0exREIX+/ABN"
    "FCTw8unbEpPvO/W/D+3zCAtfEFHv3APyEnzr8P84EQHsivXo/UUCTfgd78MAZBKpFEkQS/pc"
    "8swFlwpDAQXxAg0e8h4Swv6EAfURv/arA9wT8BZ3Dbf8YPzI+K0W8wQyAQ8RK/foC+8S1xL7"
    "/g3/ggM48Or1yPfa8Sb38RVoFl0M4hR8C2UUv/6AE+YCBw7W7drv+At48eb6yuyy6x//yRP7"
    "E/jvtvLBANfyaxOY/8MQsPV685YW3wicB8UDMw1rEqAERvnaByEQ1ulLCc8N2ALu87XzOxUH"
    "/ssWAwwQAVENNwxJ8VUXRulBD9YWWQM5CuEF4/o4E9gDFRKu76kUiP+L9TcXKQP/FJcCl/JH"
    "/vTzjvHVBCPrthMJ8KEEPADKAIPoDxObEB4XBPa79DT/PgzZ9BHxRQqAAEIWYQ0RC7j4Qwo1"
    "EOX8Fv219cYSB+sD9UPyOAaVBJ//JPE2FBD7/+1i/CoA7hBn+zT7zP8P75v0xfE7+FwXygqJ"
    "+gb0ZA807RcXkf/Y+ZYRN/XE7RTtufhZAsEITACTCOYWhe8kEUQQaArv6M39twSqEYzruwbA"
    "8Q4Uye/W8jkMfAcq6mcE5PZh7GIDc/Hy6zf4i/jV/fT3BvxmEkzqgOkMBlz1fgHQANQQ2uwC"
    "7RL0WRQU7a4Ir//Q9Bf8GQK5DQUK/gP+9+4NHOxcEIsHrgoMFFr47hTBEcf0Gu3rCyAEggbq"
    "9ikN2wSb9DX6JRTW7doN0PWiDdH7+xN5/0vutO6sEsIFLv7PD6H66g4FF58Q9BW49ZLq6v3S"
    "DkgKyA3K6q4C0QfOBB/z4/RzEOL38fRpC3D3ihE9FED30Q0EDVrvhAeF943o5e4FFZkQh+5H"
    "8ebt1ulK+nvuufxt8HDqExFq7eTuTvTlBv//Wfvm7T4HqxUI6LnvIu8CE0gIhQ6b6bX+tv31"
    "EAMEow2B6jUSXQfP/eLvDwz1/bIT8env/jIKlwP3+ewJdv8k82H6GwzmDl3rj/Oc/SvvehNi"
    "E1UAsAJjAtARfBfKBiLrnvnI64AD2fUK7hzo0gT7AhHtdfzwBkD9ovNzA5PoevXrCbMS5QZ3"
    "C8kR+f/N//YBf+zYDoTw2/ZN9WcBvxXD/5kLEfwyDU4VSxPk9U4CYxHsBqDruAFJ8v0HWQQz"
    "D/YN2gFT8pjuvu+n7CEQiPUj6cv4rBFS6tgOwvnS60fzJxY0AjAFSg2E8SARJf+O+ZAXbwJm"
    "BXvvfO6E6CX1mu+1AqLrx/sz+Vrus+s1DMAK1vkd9fgVBRMH8/7wHf0G7Dfvshb79vgL6hGa"
    "Au0KQwpiDeH6xAWcDq4BWvf8F60VFAzrBBzwDPYw90QR1hanF8oNrRUECOMHAv0iALQGswdj"
    "6GgRj+q9A18ISAc9ALXr7fNp8IMGawCX+5UQPAj47Rb+OwQu/kDouuvfCzvzbvsm6CESRxOF"
    "F731e/mZ//bonAIQ6WsJ6AQWAhv8qQqKD64TFus3+WsDEvkbAsoDaxFz+9EPAwaBEuUOD/jj"
    "9sABHun36FEIxPGIDLv2CPs1FVXrC/Kh9xD11gbFCxABv+lk/7f3xROLDID/LxGUCTD4kOvx"
    "Af3rBhS6BOoLsegmDugI8umEEmoGv/OH/DIBJAIeB34JffHLD/T/Pu23AyvyW/qc9WT20QpA"
    "C0sL0BVhDaYC1xAB7S0IxhLp954SA+yHBkvoB+iZ7wQR1/QE/qwGkwe69e4GaBNxFxjrpvcW"
    "8bAEPAPK/+P5lPWVC74CMfvk6H7yMwlv/6rywPd7+QHwIQ5P94EX5wWqD7MOtxOpAUoMx/yA"
    "B/Xv1QCBF7oFpuzeAnkVBupHDTMLhgIm9Iv1MPzbCrPuAwSR8KfsGutz+h37aAS2AgECcw64"
    "Atv3KRPSF7bqqQwaCdEHYACIF433awkNAzL1pw3k/UcTYQvLF4sJLu9K6nLrgBTp853t3BbW"
    "ASgD0AHn+XEUHwbxDKTwSRQRB3gN0/Mu9Gvy7BW6/rIKiALU6dT3PBIjE4EQPveh+c7ulBGZ"
    "AfQKjgr68Abz0PRJ8AYVJgNcC08FKBMS+ez13hbxELIKo/AxCt3+Iv0f8gcKngt47ScFhQlu"
    "AxkH4QIU/ADufQgP9TP5jwsdCkwI1fwDCeUPPRFe8PYP1fJH8bYRMw/f9c0TQ/cM6fkJbw3w"
    "9J0ICOtvFxTsKOhjEKn5gASUFN36Ifqn/Nf44PCz/bAGqg/M6+/3a/Gi6l8SdPedD1nqqBNr"
    "D5nuV/Fx+w/xOgNf95EJlxMECIQXcAe5C9H8rvdP75r6Mgn5FgEVNxRaAJQAAxFR9azpOfNv"
    "7Izq6waQCsTxtwyG8GP2VO0vDTMFzxIx/fEKBf6EEUz/+/veD7PpXvTc8icMRuseCn4Bf/8j"
    "6arthOyoC4juJfbO8pTtGxT/7Rz2MPhq67MIng=="))
ANCHOR_URL=os.environ.get("OCC_ANCHOR_URL","https://offchaincoin-node0.duckdns.org")
SERVERS_TTL_SECONDS=3600
_servers_cache={"key":None,"at":0,"obj":None}
_servers_cache_lock=threading.Lock()
# Operator email notification (optional). Values come from the
# protected data/notify.env loaded by systemd, never from chat/repo.
OPERATOR_EMAIL=os.environ.get("OCC_OPERATOR_EMAIL","").strip()
SMTP_HOST=os.environ.get("OCC_SMTP_HOST","").strip()
SMTP_PORT=int(os.environ.get("OCC_SMTP_PORT","587") or 587)
SMTP_USER=os.environ.get("OCC_SMTP_USER","")
SMTP_PASSWORD=os.environ.get("OCC_SMTP_PASSWORD","")
SMTP_FROM=os.environ.get("OCC_SMTP_FROM","").strip()
SMTP_TLS=os.environ.get("OCC_SMTP_TLS","starttls").strip().lower()
NOTIFY_REMINDER_HOURS=int(os.environ.get("OCC_NOTIFY_REMINDER_HOURS","24") or 24)
ADMIN_TOKEN=os.environ.get("OCC_ADMIN_TOKEN","")
pq=load(); lock=threading.Lock()
_rate=collections.OrderedDict(); _rate_lock=threading.Lock(); _rate_last_prune=0
_global_rate={}; _worker_state={"outbox_last":0,"notify_last":0,"outbox_errors":0,"notify_errors":0}
_health_epoch=1
_notify_wake=threading.Event(); _outbox_wake=threading.Event()
_time_cache=(0,None)
def _env_int(name,default,lo=1,hi=100000):
    try: return max(lo,min(hi,int(os.environ.get(name,default))))
    except Exception: return default
def _rate_limit(name,default): return _env_int(name,default)
# Per-IP, per-endpoint-class request budgets per minute (env-tunable).
# PQ signing/verification is expensive (~43 ms measured locally), so
# per-IP budgets alone are insufficient: rotating source IPs can keep
# every bucket under its limit while saturating a t3.micro. Global
# class budgets therefore cap total PQ/registry work regardless of
# source count. These are application-layer guards only; volumetric
# floods still need upstream mitigation (docs/DDOS-HARDENING.md).
RATE_LIMITS={
  "sign":_rate_limit("OCC_RATE_SIGN_PER_MIN",30),
  "governance":_rate_limit("OCC_RATE_GOVERNANCE_PER_MIN",30),
  "redeem":_rate_limit("OCC_RATE_REDEEM_PER_MIN",60),
  "read":_rate_limit("OCC_RATE_READ_PER_MIN",120),
  "internal":_rate_limit("OCC_RATE_INTERNAL_PER_MIN",300),
  "admin":_rate_limit("OCC_RATE_ADMIN_PER_MIN",10),
}
GLOBAL_RATE_LIMITS={
  "sign":_rate_limit("OCC_GLOBAL_RATE_SIGN_PER_MIN",120),
  "governance":_rate_limit("OCC_GLOBAL_RATE_GOVERNANCE_PER_MIN",120),
  "redeem":_rate_limit("OCC_GLOBAL_RATE_REDEEM_PER_MIN",300),
  "read":_rate_limit("OCC_GLOBAL_RATE_READ_PER_MIN",600),
  "internal":_rate_limit("OCC_GLOBAL_RATE_INTERNAL_PER_MIN",180),
  "admin":_rate_limit("OCC_GLOBAL_RATE_ADMIN_PER_MIN",60),
}
RATE_TABLE_MAX=_env_int("OCC_RATE_TABLE_MAX",10000,100,100000)
# Bound concurrent native PQ work so a flood cannot occupy every HTTP
# thread / core and starve /health. Queueing is bounded by timeout;
# callers retry (wallet/outbox/coordinator already do).
# Priority lanes: unauthenticated public signing (/time, /handshake)
# must never queue ahead of quorum/governance signing, some of which
# happens while the global registry lock is held. KEM and attestation
# ECDSA get their own small lanes too: before v40 they were unbounded
# across 64 HTTP threads on a 1 GB t3.micro (OOM/hung nodes,
# 2026-12-25). Signing is ~46 ms, KEM decap ~6 ms, P-384 ECDSA
# verify ~50 ms in pure Python: concurrency, not one operation, is
# the resource risk.
_pq_sem=threading.BoundedSemaphore(_env_int("OCC_PQ_CONCURRENCY",2,1,16))
_pq_public_sem=threading.BoundedSemaphore(1)
_kem_sem=threading.BoundedSemaphore(_env_int("OCC_KEM_CONCURRENCY",2,1,16))
_attest_sem=threading.BoundedSemaphore(_env_int("OCC_ATTEST_CONCURRENCY",2,1,16))
# In-flight request-body budget (MiB tokens): 64 threads x 4 MB
# bodies plus multipart/JSON copies retained >40 MB RSS in local
# load reproduction and can OOM a 1 GB node under scanner traffic.
_body_sem=threading.BoundedSemaphore(_env_int("OCC_BODY_BUDGET_MB",8,2,64))
def pq_sign(sk,pk,msg,public=False):
    sem=_pq_public_sem if public else _pq_sem
    if not sem.acquire(timeout=5): raise RuntimeError("pq_busy")
    try: return pq.sign(sk,pk,msg)
    finally: sem.release()
def pq_verify(pk,msg,sig,public=False):
    sem=_pq_public_sem if public else _pq_sem
    if not sem.acquire(timeout=5): raise RuntimeError("pq_busy")
    try: return pq.verify(pk,msg,sig)
    finally: sem.release()
def pq_kem_encap(pk):
    if not _kem_sem.acquire(timeout=5): raise RuntimeError("kem_busy")
    try: return pq.kem_encap(pk)
    finally: _kem_sem.release()
def pq_kem_decap(sk,ct):
    if not _kem_sem.acquire(timeout=5): raise RuntimeError("kem_busy")
    try: return pq.kem_decap(sk,ct)
    finally: _kem_sem.release()
def rate_ok(key,limit=30,window=60):
    """O(1) amortised per-IP guard.

    The previous implementation scanned all 10,000 rate keys on every
    request once the table filled (measured ~0.9 ms/request locally
    with rotating IPs), turning the guard itself into CPU amplification.
    Expired keys are pruned at most once a minute; cap eviction is
    OrderedDict popitem, never a full scan per request and never
    clear-all (rotating IPs must not reset everyone else's budget).
    """
    global _rate_last_prune
    t=now()
    with _rate_lock:
        if t-_rate_last_prune>=60:
            _rate_last_prune=t
            for k in [k for k,v in _rate.items() if not v or v[-1]<=t-window]:
                del _rate[k]
        hits=[x for x in _rate.get(key,[]) if x>t-window]
        if len(hits)>=limit:
            _rate[key]=hits; _rate.move_to_end(key); return False
        hits.append(t); _rate[key]=hits; _rate.move_to_end(key)
        while len(_rate)>RATE_TABLE_MAX:
            _rate.popitem(last=False)
        return True
def global_rate_ok(cls,window=60):
    t=now(); limit=GLOBAL_RATE_LIMITS[cls]
    with _rate_lock:
        hits=[x for x in _global_rate.get(cls,[]) if x>t-window]
        if len(hits)>=limit:
            _global_rate[cls]=hits; return False
        hits.append(t); _global_rate[cls]=hits; return True
def rate_class(path):
    if path in ("/handshake","/avvia_riscatto") or path.startswith("/attest/"): return "sign"
    if path.startswith("/governance/"): return "governance"
    if path in ("/prepare","/commit","/abort","/riscatta"): return "redeem"
    if path.startswith("/internal/"): return "internal"
    if path.startswith("/admin/"): return "admin"
    return "read"
b64=lambda b: base64.b64encode(b).decode()
ub64=lambda s: base64.b64decode(s, validate=True)
sha512=lambda b: hashlib.sha512(b).hexdigest()
fp=lambda pk: hashlib.sha512(pk).hexdigest()[:32]
canon=lambda o: json.dumps(o,sort_keys=True,separators=(",",":")).encode()
now=lambda: int(time.time())
PREPARE_TTL=24*3600; PROPOSAL_TTL=7*24*3600; ENDOWMENT=1000

def db(timeout=5):
    c=sqlite3.connect(DB,timeout=timeout); c.row_factory=sqlite3.Row
    c.execute(f"PRAGMA busy_timeout={int(timeout*1000)}")
    # Per-connection defaults (2 MB cache, mmap) multiply across
    # handler threads on a 1 GB node; keep each connection small.
    c.execute("PRAGMA cache_size=-256")
    c.execute("PRAGMA mmap_size=0")
    c.execute("PRAGMA temp_store=FILE")
    return c
def health_obj():
    """Health must answer even while a writer holds SQLite: WAL lets
    readers proceed, and on any DB error we return the last known
    epoch with degraded=true instead of hanging until client timeout
    (live 2026-12-24: /health timed out on busy nodes)."""
    global _health_epoch
    degraded=False
    try:
        with db(timeout=0.25) as c:
            _health_epoch=int(meta_get(c,"membership_epoch","1"))
    except Exception:
        degraded=True
    t=now()
    return {"esito":"OK","node":ID["fingerprint"],"name":ID["name"],
      "membership_epoch":_health_epoch,"degraded":degraded,
      "outbox_worker_age_s":(t-_worker_state["outbox_last"]) if _worker_state["outbox_last"] else None,
      "notify_worker_age_s":(t-_worker_state["notify_last"]) if _worker_state["notify_last"] else None}
def _cols(c,t): return {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
def _add(c,t,col,decl):
    if col not in _cols(c,t): c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {decl}")
def init_db():
    os.makedirs(DATA,exist_ok=True)
    with db() as c:
        # WAL: health/servers readers do not block behind a writer.
        # Backups must stop the service (checkpoint on close) or copy
        # registry.db-wal/-shm alongside registry.db.
        try:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
        except Exception: pass
        c.executescript("""
        CREATE TABLE IF NOT EXISTS coins(id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'valid', owner_fp TEXT, updated INTEGER);
        CREATE TABLE IF NOT EXISTS requests(request_id TEXT PRIMARY KEY, response TEXT NOT NULL, created INTEGER);
        CREATE TABLE IF NOT EXISTS nodes(fingerprint TEXT PRIMARY KEY, name TEXT, url TEXT,
          sign_pk BLOB, kem_pk BLOB, status TEXT NOT NULL DEFAULT 'active', joined INTEGER);
        CREATE TABLE IF NOT EXISTS proposals(id TEXT PRIMARY KEY, type TEXT, payload TEXT,
          proposer_fp TEXT, status TEXT DEFAULT 'open', result TEXT, created INTEGER);
        CREATE TABLE IF NOT EXISTS votes(proposal_id TEXT, voter_fp TEXT, approve INTEGER,
          PRIMARY KEY(proposal_id,voter_fp));
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS used_fingerprints(fingerprint TEXT PRIMARY KEY, coin_id INTEGER, version INTEGER);
        CREATE TABLE IF NOT EXISTS preparations(request_id TEXT PRIMARY KEY, canonical_hash TEXT,
          participants TEXT, coins TEXT, status TEXT, created INTEGER, expires INTEGER);
        CREATE TABLE IF NOT EXISTS reservation_coins(coin_id INTEGER PRIMARY KEY, request_id TEXT);
        CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT,
          target_fp TEXT, kind TEXT, payload TEXT, attempts INTEGER DEFAULT 0,
          next_try INTEGER DEFAULT 0, sent INTEGER DEFAULT 0, created INTEGER,
          UNIQUE(event_id,target_fp));
        CREATE TABLE IF NOT EXISTS seen_events(event_id TEXT PRIMARY KEY, created INTEGER);
        CREATE TABLE IF NOT EXISTS endowments(fingerprint TEXT PRIMARY KEY, coin_start INTEGER,
          coin_end INTEGER, issuer_fp TEXT, sealed TEXT, created INTEGER);
        CREATE TABLE IF NOT EXISTS notifications(proposal_id TEXT, kind TEXT,
          recipient TEXT, status TEXT DEFAULT 'pending', attempts INTEGER DEFAULT 0,
          next_try INTEGER DEFAULT 0, created INTEGER, sent_at INTEGER,
          last_error TEXT, PRIMARY KEY(proposal_id,kind));
        CREATE TABLE IF NOT EXISTS issuance_shares(proposal_id TEXT, node_fp TEXT,
          payload TEXT NOT NULL, created INTEGER,
          PRIMARY KEY(proposal_id,node_fp));
        CREATE TABLE IF NOT EXISTS attest_challenges(nonce_hash TEXT PRIMARY KEY,
          expires INTEGER, used INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS attest_keys(key_fp TEXT PRIMARY KEY,
          spki BLOB, expires INTEGER);
        CREATE TABLE IF NOT EXISTS verify_cooldown(key_fp TEXT PRIMARY KEY,
          failures INTEGER NOT NULL DEFAULT 0, cooldown_until INTEGER NOT NULL DEFAULT 0,
          updated INTEGER);
        """)
        # Additive migration: node0 identity/registry/proposals preserved.
        _add(c,"coins","version","INTEGER NOT NULL DEFAULT 1")
        _add(c,"nodes","endowment_issued","INTEGER NOT NULL DEFAULT 0")
        _add(c,"nodes","payment_kem_pk","BLOB")
        _add(c,"proposals","expires_at","INTEGER")
        _add(c,"proposals","voter_snapshot","TEXT")
        _add(c,"proposals","threshold","INTEGER")
        if not c.execute("SELECT value FROM meta WHERE key='membership_epoch'").fetchone():
            c.execute("INSERT INTO meta VALUES('membership_epoch','1')")
        if not c.execute("SELECT value FROM meta WHERE key='next_coin_id'").fetchone():
            m=c.execute("SELECT COALESCE(MAX(id),0)+1 n FROM coins").fetchone()["n"]
            c.execute("INSERT INTO meta VALUES('next_coin_id',?)",(str(m),))
        c.commit()
def meta_get(c,k,default="0"):
    r=c.execute("SELECT value FROM meta WHERE key=?",(k,)).fetchone()
    return r["value"] if r else default
def meta_set(c,k,v): c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)",(k,str(v)))
def identity(create=False):
    p=os.path.join(DATA,"node-identity.json")
    if os.path.exists(p):
        d=json.load(open(p)); return {k:(ub64(v) if k.endswith(("_pk","_sk")) else v) for k,v in d.items()}
    if not create: raise SystemExit("identity missing: run installer / --init")
    spk,ssk=pq.sign_keygen(); kpk,ksk=pq.kem_keygen()
    d={"name":os.environ.get("OCC_NODE_NAME","node0"),"fingerprint":fp(spk),
       "sign_pk":b64(spk),"sign_sk":b64(ssk),"kem_pk":b64(kpk),"kem_sk":b64(ksk)}
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as f: json.dump(d,f)
    return identity()
ID=None
def ensure_self():
    with db() as c:
        c.execute("INSERT OR IGNORE INTO nodes(fingerprint,name,url,sign_pk,kem_pk,status,joined) VALUES(?,?,?,?,?,'active',?)",
          (ID["fingerprint"],ID["name"],PUBLIC_URL,ID["sign_pk"],ID["kem_pk"],now()))
        if PUBLIC_URL: c.execute("UPDATE nodes SET url=?,name=? WHERE fingerprint=?",(PUBLIC_URL,ID["name"],ID["fingerprint"]))
        c.commit()
# --- Online client recognition: Android Key Attestation ---
# An HTTP caller claiming a signer digest proves nothing; only a
# hardware-attested key bound to a server challenge, package and the
# pinned release signer does. Enforcement is operator opt-in
# (OCC_REQUIRE_ATTESTATION=1 + OCC_ATTEST_ROOT_PEM=Google root PEM)
# because attestation support varies by phone; when on, it fails
# closed. Default off: cloned apps still cannot spend coins issued
# by this network (registry fingerprints) nor join Bluetooth, but a
# clone could call prepare/commit with genuine coins it holds.
REQUIRE_ATTESTATION=os.environ.get("OCC_REQUIRE_ATTESTATION","0")=="1"
ATTEST_ROOT_PEM=os.environ.get("OCC_ATTEST_ROOT_PEM","")
ATTEST_ALLOW_SOFTWARE=os.environ.get("OCC_ATTEST_ALLOW_SOFTWARE","0")=="1"
def _attest_secret():
    return hashlib.sha512(b"OCC-ATTEST-TOKEN/1|"+ID["sign_sk"]).digest()
_roots_cache={"mtime":None,"ders":None}
def _attest_roots():
    mtime=os.path.getmtime(ATTEST_ROOT_PEM)
    if _roots_cache["mtime"]!=mtime:
        _roots_cache["ders"]=attest_mod.pem_bundle_to_ders(
            open(ATTEST_ROOT_PEM,"rb").read())
        _roots_cache["mtime"]=mtime
    return _roots_cache["ders"]
def attest_challenge():
    nonce=secrets.token_bytes(32)
    with lock,db() as c:
        c.execute("DELETE FROM attest_challenges WHERE expires<?",(now(),))
        c.execute("INSERT INTO attest_challenges VALUES(?,?,0)",
                  (hashlib.sha256(nonce).hexdigest(),now()+300)); c.commit()
    return {"esito":"OK","nonce":b64(nonce),"expires_in":300,
            "package":attest_mod.PINNED_PACKAGE,
            "signer_sha256":attest_mod.PINNED_SIGNER_SHA256,
            "required":REQUIRE_ATTESTATION}
def attest_verify(obj):
    if not ATTEST_ROOT_PEM or not os.path.exists(ATTEST_ROOT_PEM):
        return 503,{"esito":"KO","error":"attestation_root_not_configured"}
    nonce=ub64(obj["nonce"]); chain=[ub64(x) for x in obj["chain"]]
    if not (1<=len(chain)<=8) or sum(len(x) for x in chain)>65536:
        return 400,{"esito":"KO","error":"bad_chain"}
    nh=hashlib.sha256(nonce).hexdigest()
    with lock,db() as c:
        row=c.execute("SELECT * FROM attest_challenges WHERE nonce_hash=?",(nh,)).fetchone()
        if not row or row["used"] or row["expires"]<now():
            return 403,{"esito":"KO","error":"bad_challenge"}
        c.execute("UPDATE attest_challenges SET used=1 WHERE nonce_hash=?",(nh,)); c.commit()
    root=_attest_roots()
    if not _attest_sem.acquire(timeout=5):
        return 503,{"esito":"KO","error":"attestation_busy"}
    try:
        leaf,att=attest_mod.verify_attestation(chain,root,nonce,
            allow_software=ATTEST_ALLOW_SOFTWARE)
    except Exception as e:
        return 403,{"esito":"KO","error":"attestation_invalid","detail":str(e)[:120]}
    finally:
        _attest_sem.release()
    transcript=b"OCC-ATTEST/1|"+nonce+b"|"+attest_mod.PINNED_PACKAGE.encode()+b"|"+attest_mod.PINNED_SIGNER_SHA256.encode()
    kind,_=attest_mod.parse_spki(leaf.spki)
    alg="1.2.840.10045.4.3.2" if kind=="ecdsa" else "1.2.840.113549.1.1.11"
    if not attest_mod.verify_signature(leaf.spki,alg,transcript,ub64(obj["signature"])):
        return 403,{"esito":"KO","error":"attestation_signature_invalid"}
    key_fp=hashlib.sha256(leaf.spki.raw).hexdigest()[:32]
    expires=now()+600
    with lock,db() as c:
        c.execute("INSERT OR REPLACE INTO attest_keys VALUES(?,?,?)",
                  (key_fp,leaf.spki.raw,expires)); c.commit()
    token=hmac.new(_attest_secret(),f"{key_fp}|{expires}".encode(),hashlib.sha256).hexdigest()
    return 200,{"esito":"OK","key_fp":key_fp,"token":token,"expires":expires,
                "security_level":att["security_level"]}
def attest_guard(headers,path,rid,chash):
    """(error_or_None, key_fp). No-op unless enforced; key_fp still
    returned when present so negative-Verify cooldown can bind to it
    even before enforcement is switched on."""
    if not REQUIRE_ATTESTATION:
        return None,(headers.get("X-OCC-Attest-Key-Fp","") or None)
    key_fp=headers.get("X-OCC-Attest-Key-Fp","")
    token=headers.get("X-OCC-Attest-Token","")
    sig=headers.get("X-OCC-Attest-Sig","")
    with db() as c:
        row=c.execute("SELECT * FROM attest_keys WHERE key_fp=?",(key_fp,)).fetchone()
    if not row or row["expires"]<now():
        return (403,{"esito":"KO","error":"attestation_required"}),key_fp
    expect=hmac.new(_attest_secret(),f"{key_fp}|{row['expires']}".encode(),hashlib.sha256).hexdigest()
    if not secrets.compare_digest(token,expect):
        return (403,{"esito":"KO","error":"attestation_token_invalid"}),key_fp
    spki=attest_mod.parse_one(row["spki"])[0]
    kind,_=attest_mod.parse_spki(spki)
    alg="1.2.840.10045.4.3.2" if kind=="ecdsa" else "1.2.840.113549.1.1.11"
    transcript=f"OCC-ATTEST-REQ/1|{path}|{rid}|{chash}".encode()
    if not _attest_sem.acquire(timeout=5):
        return (503,{"esito":"KO","error":"attestation_busy"}),key_fp
    try:
        ok=attest_mod.verify_signature(spki,alg,transcript,ub64(sig))
    except Exception: ok=False
    finally: _attest_sem.release()
    if not ok:
        return (403,{"esito":"KO","error":"attestation_signature_invalid"}),key_fp
    return None,key_fp

# --- Negative-Verify cooldown (2026-12-25, Daniele) ---
# Random-coin Verify loops from many devices/IPs are application-layer
# DDoS. Definitive registry rejections cool down the attestation key
# fingerprint: 2,4,8,16 minutes, fifth failure 24h; success resets.
# Checked with one indexed DB read before decapsulation/registry work.
VERIFY_COOLDOWN_SECONDS=[120,240,480,960,24*3600]
DEFINITIVE_VERIFY_ERRORS=("unknown_coin:","coin_not_valid:",
  "seed_mismatch_or_already_redeemed:")
def cooldown_check(key_fp):
    if not key_fp: return None
    with db(timeout=1) as c:
        r=c.execute("SELECT cooldown_until FROM verify_cooldown WHERE key_fp=?",
                    (key_fp,)).fetchone()
    if r and int(r["cooldown_until"])>now():
        retry=int(r["cooldown_until"])-now()
        return 429,{"esito":"KO","error":"verify_cooldown","retry_after":retry,
          "detail":f"too many rejected Verify attempts from this device key; retry in {retry} seconds"}
    return None
def cooldown_record(key_fp,resp):
    """Record definitive rejection / reset on success. Returns resp."""
    if not key_fp or not isinstance(resp,dict): return resp
    err=str(resp.get("error",""))
    try:
        with lock,db() as c:
            if resp.get("esito")=="OK":
                c.execute("DELETE FROM verify_cooldown WHERE key_fp=?",(key_fp,)); c.commit()
            elif err.startswith(DEFINITIVE_VERIFY_ERRORS):
                r=c.execute("SELECT failures FROM verify_cooldown WHERE key_fp=?",
                            (key_fp,)).fetchone()
                failures=(int(r["failures"]) if r else 0)+1
                delay=VERIFY_COOLDOWN_SECONDS[min(failures,len(VERIFY_COOLDOWN_SECONDS))-1]
                c.execute("INSERT OR REPLACE INTO verify_cooldown VALUES(?,?,?,?)",
                          (key_fp,failures,now()+delay,now())); c.commit()
                resp={**resp,"cooldown_seconds":delay,"verify_failures":failures}
    except Exception: pass
    return resp

def signed(obj,domain,public=False):
    msg=domain+b"|"+canon(obj)
    return {**obj,"signature":b64(pq_sign(ID["sign_sk"],ID["sign_pk"],msg,public=public)),"signer_fp":ID["fingerprint"]}
def verify_signed(obj,domain,sign_pk):
    try:
        core={k:v for k,v in obj.items() if k not in ("signature","signer_fp")}
        return pq_verify(sign_pk,domain+b"|"+canon(core),ub64(obj["signature"]))
    except Exception: return False
def active_nodes(c):
    return c.execute("SELECT * FROM nodes WHERE status='active' ORDER BY fingerprint").fetchall()
def quorum_size(n): return n if n<=3 else n//2+1
def anchor_trusted():
    """{anchor_fp: sign_pk} if the pinned anchor is self-consistent."""
    try:
        pk=ub64(ANCHOR_SIGN_PK)
    except Exception:
        return {}
    if len(pk)!=2080 or fp(pk)!=ANCHOR_FP: return {}
    return {ANCHOR_FP:pk}
def verify_servers_obj(obj,trusted):
    """Verify a signed /servers envelope against trusted signers
    {fingerprint: sign_pk bytes}. Returns the signed core dict, or
    None. The core travels base64-encoded (core_b64) so verification
    never depends on re-canonicalising JSON on another platform;
    outer fields must match the core exactly, every fingerprint must
    be SHA512(sign_pk)[:32], the signer must be a table member AND
    trusted (pinned anchor or previously learned validator), and the
    table must be fresh (issued_at/expires_at, 1 h TTL, 5 min skew).
    Unsigned tables are rejected: no downgrade."""
    try:
        core_bytes=ub64(obj["core_b64"]); core=json.loads(core_bytes)
        if canon(core)!=core_bytes: return None
        if core.get("esito")!="OK": return None
        epoch=int(core["membership_epoch"]); issued=int(core["issued_at"])
        expires=int(core["expires_at"]); t=now()
        if epoch<1 or not (0<expires-issued<=SERVERS_TTL_SECONDS): return None
        if issued>t+300 or expires<t-300: return None
        servers=core["servers"]
        if not isinstance(servers,list) or not servers: return None
        if core.get("quorum_policy")!="all_if_n_le_3_else_majority": return None
        if int(core["quorum_size"])!=quorum_size(len(servers)): return None
        seen_fp=set(); seen_url=set(); by_fp={}
        for s in servers:
            spk=ub64(s["sign_pk"]); kpk=ub64(s["kem_pk"])
            if len(spk)!=2080 or len(kpk)!=1088: return None
            if fp(spk)!=s["fingerprint"]: return None
            if s["fingerprint"] in seen_fp or s["url"] in seen_url: return None
            seen_fp.add(s["fingerprint"]); seen_url.add(s["url"])
            by_fp[s["fingerprint"]]=spk
            pay=s.get("payment_kem_pk")
            if pay is not None:
                pay_pk=ub64(pay)
                if len(pay_pk)!=1088: return None
                if s.get("payment_key_fingerprint")!=hashlib.sha256(pay_pk).hexdigest()[:16]:
                    return None
        signer_fp=obj["signer_fp"]
        if signer_fp not in by_fp: return None
        if trusted.get(signer_fp)!=by_fp[signer_fp]: return None
        if obj.get("servers")!=servers: return None
        if int(obj.get("membership_epoch",-1))!=epoch: return None
        if int(obj.get("quorum_size",-1))!=int(core["quorum_size"]): return None
        if not pq_verify(by_fp[signer_fp],b"OCCPQ_SERVERS_V1|"+core_bytes,
                         ub64(obj["signature"])): return None
        return core
    except Exception:
        return None
def servers_obj():
    """Signed validator table (v41). Cached 60 s per membership
    content: PQ signing is ~43 ms, so an unauthenticated /servers
    flood must not become a signing amplifier. issued_at/expires_at
    bound replay of a stale table to the 1 h TTL; epoch anti-rollback
    in the wallet covers the rest."""
    global _health_epoch
    with db() as c:
        rows=active_nodes(c); epoch=int(meta_get(c,"membership_epoch","1")); _health_epoch=epoch
    core={"esito":"OK","servers":[{"name":r["name"],"url":r["url"],"fingerprint":r["fingerprint"],
      "sign_pk":b64(r["sign_pk"]),"kem_pk":b64(r["kem_pk"]),
      "payment_kem_pk":b64(r["payment_kem_pk"]) if r["payment_kem_pk"] else None,
      "payment_key_fingerprint":hashlib.sha256(r["payment_kem_pk"]).hexdigest()[:16] if r["payment_kem_pk"] else None} for r in rows],
      "quorum_size":quorum_size(len(rows)),
      "quorum_policy":"all_if_n_le_3_else_majority","membership_epoch":epoch}
    key=sha512(canon(core))
    with _servers_cache_lock:
        if (_servers_cache["key"]==key and _servers_cache["obj"] is not None
                and _servers_cache["at"]>=now()-60):
            return _servers_cache["obj"]
        issued=now()
        core={**core,"issued_at":issued,"expires_at":issued+SERVERS_TTL_SECONDS}
        obj=signed(core,b"OCCPQ_SERVERS_V1",public=True)
        obj["core_b64"]=b64(canon(core))
        _servers_cache.update(key=key,at=issued,obj=obj)
        return obj
def enqueue(c,target_fp,kind,payload,event_id):
    if target_fp==ID["fingerprint"]: return
    cur=c.execute("INSERT OR IGNORE INTO outbox(event_id,target_fp,kind,payload,created) VALUES(?,?,?,?,?)",
              (event_id,target_fp,kind,json.dumps(payload),now()))
    if cur.rowcount: _outbox_wake.set()
def enqueue_all(c,kind,payload,event_id,include_excluded=False):
    q="SELECT fingerprint FROM nodes" if include_excluded else "SELECT fingerprint FROM nodes WHERE status='active'"
    for r in c.execute(q): enqueue(c,r["fingerprint"],kind,payload,event_id)

# --- ChaCha20 for sealed endowment delivery (KEM ss -> enc/mac keys) ---
def _rot(v,n): return ((v<<n)|(v>>(32-n)))&0xffffffff
def _qr(x,a,b,c,d):
    x[a]=(x[a]+x[b])&0xffffffff; x[d]^=x[a]; x[d]=_rot(x[d],16)
    x[c]=(x[c]+x[d])&0xffffffff; x[b]^=x[c]; x[b]=_rot(x[b],12)
    x[a]=(x[a]+x[b])&0xffffffff; x[d]^=x[a]; x[d]=_rot(x[d],8)
    x[c]=(x[c]+x[d])&0xffffffff; x[b]^=x[c]; x[b]=_rot(x[b],7)
_libcrypto=None
for _name in ("libcrypto.so.3","libcrypto.so","libcrypto.dylib"):
    try:
        _libcrypto=ctypes.CDLL(_name); break
    except Exception: pass
if _libcrypto is not None:
    try:
        _libcrypto.EVP_CIPHER_CTX_new.argtypes=[]
        _libcrypto.EVP_CIPHER_CTX_new.restype=ctypes.c_void_p
        _libcrypto.EVP_CIPHER_CTX_free.argtypes=[ctypes.c_void_p]
        _libcrypto.EVP_chacha20.argtypes=[]
        _libcrypto.EVP_chacha20.restype=ctypes.c_void_p
        _libcrypto.EVP_EncryptInit_ex.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_char_p,ctypes.c_char_p]
        _libcrypto.EVP_EncryptUpdate.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.POINTER(ctypes.c_int),ctypes.c_char_p,ctypes.c_int]
    except Exception: _libcrypto=None
def chacha20(key,nonce,data):
    # Initial counter 1, exactly as Android Crypto.chacha20. The first
    # governance build used counter 0: its endowments still authenticate
    # (MAC is counter-independent) and the app opens them via a legacy
    # counter-0 fallback, but new seals must use counter 1.
    # OpenSSL EVP when present: pure Python measured 2.3 s/MB, so a
    # large sealed governance/endowment payload could stall a
    # t3.micro for seconds; EVP does 1 MB in ~2 ms. IV is the
    # 32-bit counter (1, little-endian) followed by the 12-byte nonce.
    if _libcrypto is not None and data:
        ctx=_libcrypto.EVP_CIPHER_CTX_new()
        if ctx:
            try:
                out=ctypes.create_string_buffer(len(data)+16)
                outl=ctypes.c_int(0)
                iv=struct.pack("<I",1)+nonce
                if (_libcrypto.EVP_EncryptInit_ex(ctx,_libcrypto.EVP_chacha20(),None,key,iv)==1
                    and _libcrypto.EVP_EncryptUpdate(ctx,out,ctypes.byref(outl),data,len(data))==1
                    and outl.value==len(data)):
                    return out.raw[:len(data)]
            finally:
                _libcrypto.EVP_CIPHER_CTX_free(ctx)
    const=b"expand 32-byte k"; out=bytearray()
    for block in range((len(data)+63)//64):
        ctr=block+1
        st=list(struct.unpack("<4I",const)+struct.unpack("<8I",key)+(ctr,)+struct.unpack("<3I",nonce))
        w=st[:]
        for _ in range(10):
            _qr(w,0,4,8,12);_qr(w,1,5,9,13);_qr(w,2,6,10,14);_qr(w,3,7,11,15)
            _qr(w,0,5,10,15);_qr(w,1,6,11,12);_qr(w,2,7,8,13);_qr(w,3,4,9,14)
        ks=struct.pack("<16I",*[((w[i]+st[i])&0xffffffff) for i in range(16)])
        chunk=data[block*64:(block+1)*64]
        out+=bytes(a^b for a,b in zip(chunk,ks))
    return bytes(out)
def seal_endowment(payment_pk,coins_text):
    """Seal the endowment exactly as the Android app imports sealed coins:
    OCCPQKEM1 + payment-key fingerprint + loop-KEM ciphertext +
    Crypto.seal(shared secret, issuer-signed coin package ZIP).
    The bearer seeds therefore never leave the issuer in clear and only
    the operator phone holding the payment secret key can open them."""
    transfer_id=str(uuid.uuid4())
    msg=b"OFFCHAINCOIN-PQ-COIN-BATCH/1|"+transfer_id.encode()+b"|"+coins_text
    signature=pq_sign(ID["sign_sk"],ID["sign_pk"],msg)
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as z:
        z.writestr("coins.txt",coins_text)
        z.writestr("signature.bin",signature)
        z.writestr("pubkey.bin",ID["sign_pk"])
        z.writestr("transfer-id.txt",transfer_id)
    package=buf.getvalue()
    ct,ss=pq_kem_encap(payment_pk)
    def derive(label):
        return hmac.new(ss,f"OFFCHAINCOIN-PQ-DEMO-V1|{label}".encode(),
                        hashlib.sha256).digest()
    nonce=secrets.token_bytes(12)
    cipher=chacha20(derive("enc"),nonce,package)
    tag=hmac.new(derive("mac"),nonce+cipher,hashlib.sha256).digest()
    payment_fp=hashlib.sha256(payment_pk).hexdigest()[:16]
    sealed=(b"OCCPQKEM1"+payment_fp.encode()+ct+nonce+cipher+tag)
    return b64(sealed)

# --- Online KEM sealing (2026-12-25) ---
# Wallet->validator and validator->validator payloads are sealed with
# the loop KEM to the recipient validator kem_pk, same OCCPQKEM1
# envelope as sealed coin files. TLS remains transport only: recorded
# traffic must not yield coin seeds to a future quantum attacker
# (harvest-now/decrypt-later). Legacy plaintext is rejected unless the
# operator explicitly enables a migration window.
ALLOW_LEGACY_PLAINTEXT=os.environ.get("OCC_ALLOW_LEGACY_PLAINTEXT","0")=="1"
def _seal_derive(ss,label):
    return hmac.new(ss,f"OFFCHAINCOIN-PQ-DEMO-V1|{label}".encode(),
                    hashlib.sha256).digest()
def seal_bytes(recipient_pk,plaintext):
    ct,ss=pq_kem_encap(recipient_pk)
    nonce=secrets.token_bytes(12)
    cipher=chacha20(_seal_derive(ss,"enc"),nonce,plaintext)
    tag=hmac.new(_seal_derive(ss,"mac"),nonce+cipher,hashlib.sha256).digest()
    fp16=hashlib.sha256(recipient_pk).hexdigest()[:16]
    return b"OCCPQKEM1"+fp16.encode()+ct+nonce+cipher+tag
def open_sealed(data):
    if not isinstance(data,(bytes,bytearray)) or len(data)<=9+16+2189+12+32 \
       or bytes(data[:9])!=b"OCCPQKEM1":
        raise ValueError("sealed_payload_required")
    fp16=bytes(data[9:25]).decode()
    if fp16!=hashlib.sha256(ID["kem_pk"]).hexdigest()[:16]:
        raise ValueError("sealed_to_other_validator")
    ct=bytes(data[25:25+2189]); sealed=bytes(data[25+2189:])
    nonce,cipher,tag=sealed[:12],sealed[12:-32],sealed[-32:]
    ss=pq_kem_decap(ID["kem_sk"],ct)
    expect=hmac.new(_seal_derive(ss,"mac"),nonce+cipher,hashlib.sha256).digest()
    if not hmac.compare_digest(expect,tag):
        raise ValueError("sealed_payload_authentication_failed")
    return chacha20(_seal_derive(ss,"enc"),nonce,cipher)
def unseal_obj(obj):
    """JSON envelope {sealed_b64, ...clear routing fields}: inner
    object is authoritative; clear routing fields must match it."""
    if not isinstance(obj,dict) or "sealed_b64" not in obj:
        if ALLOW_LEGACY_PLAINTEXT: return obj
        raise ValueError("sealed_payload_required")
    inner=json.loads(open_sealed(ub64(obj["sealed_b64"])).decode())
    if not isinstance(inner,dict): raise ValueError("bad_sealed_payload")
    for k in ("request_id","canonical_hash","participants"):
        if k in obj and obj[k]!=inner.get(k):
            raise ValueError("sealed_routing_mismatch")
    return inner

# --- Quorum redemption: prepare / commit / replicate ---
def parse_payload(text):
    lines=[l.strip() for l in text.splitlines() if l.strip()]
    if not lines or len(lines)>10000: raise ValueError("empty_or_oversized_batch")
    parsed=[]
    for l in lines:
        m=re.fullmatch(r"(\d+)//([0-9a-fA-F]{64})//([0-9a-fA-F]{128})",l)
        if not m: raise ValueError("bad_coin_line")
        parsed.append((int(m.group(1)),m.group(2).lower(),m.group(3).lower()))
    if len({p[0] for p in parsed})!=len(parsed): raise ValueError("duplicate_coin_id")
    return sorted(parsed)
def canonical_hash(request_id,participants,parsed):
    payload="\n".join(f"{i}//{s}//{h}" for i,s,h in parsed)
    return sha512(f"OCCPQ_PREPARE_V2|{request_id}|{','.join(sorted(participants))}|{payload}".encode())
def expire_preparations(c):
    rows=c.execute("SELECT request_id FROM preparations WHERE status='prepared' AND expires<?",(now(),)).fetchall()
    for r in rows:
        c.execute("DELETE FROM reservation_coins WHERE request_id=?",(r["request_id"],))
        c.execute("UPDATE preparations SET status='expired' WHERE request_id=?",(r["request_id"],))
def _recovery_locked_ids(c):
    locked=set()
    for row in c.execute("SELECT payload FROM proposals WHERE type='replace_lost' AND status IN ('open','preparing')"):
        try:
            payload=json.loads(row["payload"])
            locked.update(int(x) for x in payload.get("exempt_ids",[]))
            locked.update(int(x) for x in payload.get("revoked_ids",[]))
        except Exception: continue
    return locked
def prepare(request_id,participants,chash,payload_text):
    participants=sorted(participants)
    with lock,db() as c:
        expire_preparations(c)
        old=c.execute("SELECT * FROM preparations WHERE request_id=?",(request_id,)).fetchone()
        if old:
            if old["canonical_hash"]!=chash or json.loads(old["participants"])!=participants:
                return {"esito":"KO","error":"request_conflict"}
            if old["status"]=="aborted":
                return {"esito":"KO","error":"preparation_aborted"}
            if old["status"] in ("prepared","committed"):
                coins=json.loads(old["coins"])
                return signed({"esito":"OK","status":old["status"],"request_id":request_id,
                  "canonical_hash":chash,"participants":participants,
                  "coin_ids":[x["id"] for x in coins],"node":ID["fingerprint"]},b"OCCPQ_PREPARE_V2")
            return {"esito":"KO","error":"preparation_expired"}
        active={r["fingerprint"] for r in active_nodes(c)}
        if ID["fingerprint"] not in participants: return {"esito":"KO","error":"self_not_in_quorum"}
        if not set(participants)<=active: return {"esito":"KO","error":"unknown_participant"}
        if len(participants)!=quorum_size(len(active)) or len(set(participants))!=len(participants):
            return {"esito":"KO","error":"bad_quorum_size"}
        try: parsed=parse_payload(payload_text)
        except ValueError as e: return {"esito":"KO","error":str(e)}
        if canonical_hash(request_id,participants,parsed)!=chash:
            return {"esito":"KO","error":"canonical_hash_mismatch"}
        locked=_recovery_locked_ids(c)
        coins=[]
        for cid,oldseed,hashnew in parsed:
            if cid in locked: return {"esito":"KO","error":f"coin_recovery_locked:{cid}"}
            r=c.execute("SELECT * FROM coins WHERE id=?",(cid,)).fetchone()
            if not r: return {"esito":"KO","error":f"unknown_coin:{cid}"}
            if r["status"]!="valid": return {"esito":"KO","error":f"coin_not_valid:{cid}"}
            if r["fingerprint"]==hashnew:
                # Already rotated to exactly this attempt's hashNew
                # (e.g. old quorum committed, response lost, then a
                # participant was excluded and client retries with a
                # fresh quorum): converge, never delete pending.
                coins.append({"id":cid,"old_fp":r["fingerprint"],"hash_new":hashnew,
                              "base_version":r["version"],"already_committed":True})
                continue
            if sha512(oldseed.encode())!=r["fingerprint"]:
                return {"esito":"KO","error":f"seed_mismatch_or_already_redeemed:{cid}"}
            if c.execute(
                "SELECT 1 FROM used_fingerprints WHERE fingerprint=?",(hashnew,)).fetchone() or c.execute(
                "SELECT 1 FROM coins WHERE fingerprint=?",(hashnew,)).fetchone():
                return {"esito":"KO","error":f"seed_mismatch_or_already_redeemed:{cid}"}
            res=c.execute("SELECT request_id FROM reservation_coins WHERE coin_id=?",(cid,)).fetchone()
            if res: return {"esito":"KO","error":f"coin_reserved:{cid}"}
            coins.append({"id":cid,"old_fp":r["fingerprint"],"hash_new":hashnew,"base_version":r["version"]})
        status="committed" if all(x.get("already_committed") for x in coins) else "prepared"
        c.execute("INSERT INTO preparations VALUES(?,?,?,?,?,?,?)",
          (request_id,chash,json.dumps(participants),json.dumps(coins),status,now(),now()+PREPARE_TTL))
        for x in coins:
            if not x.get("already_committed"):
                c.execute("INSERT INTO reservation_coins VALUES(?,?)",(x["id"],request_id))
        c.commit()
        return signed({"esito":"OK","status":status,"request_id":request_id,"canonical_hash":chash,
          "participants":participants,"coin_ids":[x["id"] for x in coins],"node":ID["fingerprint"]},
          b"OCCPQ_PREPARE_V2")
def abort_preparation(request_id,participants,chash,payload_text):
    """Release reservations for an attempt that can no longer commit
    (membership changed). Proof is the canonical payload/hash; a
    committed preparation is never undone. A tombstone blocks a late
    prepare of the same request after abort."""
    participants=sorted(participants)
    try: parsed=parse_payload(payload_text)
    except ValueError as e: return {"esito":"KO","error":str(e)}
    if canonical_hash(request_id,participants,parsed)!=chash:
        return {"esito":"KO","error":"canonical_hash_mismatch"}
    with lock,db() as c:
        expire_preparations(c)
        r=c.execute("SELECT * FROM preparations WHERE request_id=?",(request_id,)).fetchone()
        if r and (r["canonical_hash"]!=chash or json.loads(r["participants"])!=participants):
            return {"esito":"KO","error":"request_conflict"}
        if r and r["status"]=="committed":
            status="committed"
        elif r and r["status"]=="prepared":
            c.execute("DELETE FROM reservation_coins WHERE request_id=?",(request_id,))
            c.execute("UPDATE preparations SET status='aborted' WHERE request_id=?",(request_id,))
            status="aborted"
        elif r:
            status=r["status"]
        else:
            coins=[{"id":cid,"old_fp":sha512(old.encode()),"hash_new":h,"base_version":0}
                   for cid,old,h in parsed]
            c.execute("INSERT INTO preparations VALUES(?,?,?,?,?,?,?)",
              (request_id,chash,json.dumps(participants),json.dumps(coins),"aborted",now(),now()+PREPARE_TTL))
            status="aborted"
        c.commit()
        return signed({"esito":"OK","status":status,"request_id":request_id,
          "canonical_hash":chash,"participants":participants,"node":ID["fingerprint"]},b"OCCPQ_ABORT_V1")
def prep_status(c,request_id):
    expire_preparations(c)
    r=c.execute("SELECT * FROM preparations WHERE request_id=?",(request_id,)).fetchone()
    if not r: return {"status":"not_found","request_id":request_id,"node":ID["fingerprint"]}
    coins=json.loads(r["coins"])
    return {"status":r["status"],"request_id":request_id,"canonical_hash":r["canonical_hash"],
      "participants":json.loads(r["participants"]),"coin_ids":[x["id"] for x in coins],
      "versions":{str(x["id"]):x["base_version"] for x in coins},"node":ID["fingerprint"]}
def commit_local(request_id,chash,participants):
    participants=sorted(participants)
    with lock,db() as c:
        expire_preparations(c)
        r=c.execute("SELECT * FROM preparations WHERE request_id=?",(request_id,)).fetchone()
        if not r: return {"esito":"KO","error":"not_prepared"}
        if r["canonical_hash"]!=chash or json.loads(r["participants"])!=participants:
            return {"esito":"KO","error":"request_conflict"}
        coins=json.loads(r["coins"])
        if r["status"]=="committed":
            return signed({"esito":"OK","status":"committed","request_id":request_id,"canonical_hash":chash,
              "participants":participants,"coin_ids":[x["id"] for x in coins],"node":ID["fingerprint"]},
              b"OCCPQ_COMMIT_V2")
        if r["status"]!="prepared": return {"esito":"KO","error":"preparation_expired"}
        for x in coins:
            if x.get("already_committed"): continue
            row=c.execute("SELECT * FROM coins WHERE id=?",(x["id"],)).fetchone()
            if x["id"] in _recovery_locked_ids(c):
                return {"esito":"KO","error":f"coin_recovery_locked:{x['id']}"}
            if not row or row["status"]!="valid" or row["fingerprint"]!=x["old_fp"] or row["version"]!=x["base_version"]:
                return {"esito":"KO","error":f"seed_mismatch_or_already_redeemed:{x['id']}"}
        updates=[]
        for x in coins:
            if x.get("already_committed"):
                updates.append({"id":x["id"],"fingerprint":x["hash_new"],"version":x["base_version"]}); continue
            nv=x["base_version"]+1
            c.execute("INSERT OR IGNORE INTO used_fingerprints VALUES(?,?,?)",(x["old_fp"],x["id"],x["base_version"]))
            c.execute("UPDATE coins SET fingerprint=?,version=?,updated=? WHERE id=?",(x["hash_new"],nv,now(),x["id"]))
            updates.append({"id":x["id"],"fingerprint":x["hash_new"],"version":nv})
        c.execute("DELETE FROM reservation_coins WHERE request_id=?",(request_id,))
        c.execute("UPDATE preparations SET status='committed' WHERE request_id=?",(request_id,))
        event={"kind":"coin_update","event_id":f"coin:{request_id}","request_id":request_id,
               "canonical_hash":chash,"coins":updates}
        for row in active_nodes(c):
            if row["fingerprint"] not in participants:
                enqueue(c,row["fingerprint"],"replicate",event,event["event_id"])
        c.commit()
        return signed({"esito":"OK","status":"committed","request_id":request_id,"canonical_hash":chash,
          "participants":participants,"coin_ids":[x["id"] for x in coins],"node":ID["fingerprint"]},
          b"OCCPQ_COMMIT_V2")
def internal_call(url,path,obj,timeout=4,kem_pk=None):
    core=dict(obj)
    msg=b"OCCPQ_INTERNAL_V2|"+path.encode()+b"|"+canon(core)
    signed_body={**core,"signer_pk":b64(ID["sign_pk"]),
          "signature":b64(pq_sign(ID["sign_sk"],ID["sign_pk"],msg))}
    if kem_pk:
        body={"sealed_b64":b64(seal_bytes(kem_pk,canon(signed_body)))}
    elif ALLOW_LEGACY_PLAINTEXT:
        body=signed_body
    else:
        raise ValueError("peer_kem_pk_unknown")
    req=urllib.request.Request(url.rstrip("/")+path,data=json.dumps(body).encode(),
      headers={"Content-Type":"application/json"},method="POST")
    with urllib.request.urlopen(req,timeout=timeout) as resp:
        raw=resp.read(2_000_001)
        if len(raw)>2_000_000: raise ValueError("peer_response_too_large")
        return json.loads(raw)
def verify_internal(c,path,obj):
    try:
        signer_pk=ub64(obj["signer_pk"]); sig=ub64(obj["signature"]); sfp=fp(signer_pk)
        row=c.execute("SELECT * FROM nodes WHERE fingerprint=? AND status!='excluded'",(sfp,)).fetchone()
        if not row or row["sign_pk"]!=signer_pk: return None
        core={k:v for k,v in obj.items() if k not in ("signature","signer_pk")}
        msg=b"OCCPQ_INTERNAL_V2|"+path.encode()+b"|"+canon(core)
        return sfp if pq_verify(signer_pk,msg,sig) else None
    except Exception: return None
def coordinator_commit(request_id,chash,participants):
    participants=sorted(participants)
    with db() as c:
        nodes={r["fingerprint"]:dict(r) for r in active_nodes(c)}
    if ID["fingerprint"] not in participants or not set(participants)<=set(nodes):
        return 400,{"esito":"KO","error":"bad_quorum"}
    # Verify every participant prepared the same request before any commit.
    for p in participants:
        try:
            if p==ID["fingerprint"]:
                with lock,db() as c: st=prep_status(c,request_id); c.commit()
            else:
                st=internal_call(nodes[p]["url"],"/internal/status",
                    {"request_id":request_id,"canonical_hash":chash,"participants":participants},
                    kem_pk=nodes[p]["kem_pk"])
                if not verify_signed(st,b"OCCPQ_INTERNAL_STATUS_V2",nodes[p]["sign_pk"]):
                    raise ValueError("bad status signature")
        except Exception as e:
            return 503,{"esito":"KO","error":"commit_incomplete",
              "detail":f"status peer {p[:8]}: {type(e).__name__}"}
        if st.get("status") not in ("prepared","committed") or st.get("canonical_hash")!=chash \
           or sorted(st.get("participants",[]))!=participants:
            return 503,{"esito":"KO","error":"commit_incomplete",
              "detail":f"status peer {p[:8]}: {st.get('status')}"}
    coin_ids=None
    for p in participants:
        try:
            if p==ID["fingerprint"]:
                resp=commit_local(request_id,chash,participants)
            else:
                resp=internal_call(nodes[p]["url"],"/internal/commit",
                    {"request_id":request_id,"canonical_hash":chash,"participants":participants},
                    kem_pk=nodes[p]["kem_pk"])
                if not verify_signed(resp,b"OCCPQ_COMMIT_V2",nodes[p]["sign_pk"]):
                    raise ValueError("bad commit signature")
        except Exception as e:
            return 503,{"esito":"KO","error":"commit_incomplete",
              "detail":f"commit peer {p[:8]}: {type(e).__name__}"}
        if resp.get("esito")!="OK":
            return 503,{"esito":"KO","error":"commit_incomplete",
              "detail":f"commit peer {p[:8]}: {resp.get('error')}"}
        coin_ids=resp.get("coin_ids",coin_ids)
    return 200,signed({"esito":"OK","status":"committed","request_id":request_id,"canonical_hash":chash,
      "participants":participants,"coin_ids":coin_ids or [],"node":ID["fingerprint"]},b"OCCPQ_COMMIT_V2")
def apply_replicate(c,event):
    kind=event.get("kind")
    if kind=="coin_update":
        for x in event["coins"]:
            row=c.execute("SELECT * FROM coins WHERE id=?",(x["id"],)).fetchone()
            if not row:
                c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,?)",
                          (x["id"],x["fingerprint"],now(),x["version"]))
            elif x["version"]>row["version"]:
                c.execute("INSERT OR IGNORE INTO used_fingerprints VALUES(?,?,?)",
                          (row["fingerprint"],x["id"],row["version"]))
                c.execute("UPDATE coins SET fingerprint=?,version=?,updated=? WHERE id=?",
                          (x["fingerprint"],x["version"],now(),x["id"]))
            elif x["version"]==row["version"] and x["fingerprint"]!=row["fingerprint"]:
                raise ValueError("replica_conflict")
            meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),x["id"]+1))
    elif kind=="endowment":
        for cid,fin in zip(event["coin_ids"],event["fingerprints"]):
            row=c.execute("SELECT * FROM coins WHERE id=?",(cid,)).fetchone()
            if not row:
                c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,1)",
                          (cid,fin,now()))
            elif row["fingerprint"]!=fin and row["version"]==1:
                raise ValueError("endowment_conflict")
            meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),cid+1))
        c.execute("INSERT OR REPLACE INTO endowments VALUES(?,?,?,?,?,?)",
          (event["fingerprint"],event["coin_ids"][0],event["coin_ids"][-1],
           event.get("issuer_fp",""),event.get("sealed"),now()))
        c.execute("UPDATE nodes SET endowment_issued=1 WHERE fingerprint=?",(event["fingerprint"],))
    elif kind=="governance_executed":
        apply_executed(c,event)
    else: raise ValueError("unknown_event")
def redeem_legacy(request_id,payload_text):
    with lock,db() as c:
        if len(active_nodes(c))!=1:
            return {"esito":"KO","error":"quorum_required"}
        old=c.execute("SELECT response FROM requests WHERE request_id=?",(request_id,)).fetchone()
        if old: return json.loads(old["response"])
        try: parsed=parse_payload(payload_text); err=None
        except ValueError as e: parsed=[]; err=str(e)
        if not err:
            locked=_recovery_locked_ids(c)
            for cid,oldseed,hashnew in parsed:
                if cid in locked: err=f"coin_recovery_locked:{cid}"; break
                r=c.execute("SELECT * FROM coins WHERE id=?",(cid,)).fetchone()
                if not r: err=f"unknown_coin:{cid}"; break
                if r["status"]!="valid": err=f"coin_not_valid:{cid}"; break
                if sha512(oldseed.encode())!=r["fingerprint"]:
                    err=f"seed_mismatch_or_already_redeemed:{cid}"; break
        if err: resp={"esito":"KO","error":err}
        else:
            for cid,oldseed,hashnew in parsed:
                r=c.execute("SELECT * FROM coins WHERE id=?",(cid,)).fetchone()
                c.execute("INSERT OR IGNORE INTO used_fingerprints VALUES(?,?,?)",(r["fingerprint"],cid,r["version"]))
                c.execute("UPDATE coins SET fingerprint=?,version=version+1,updated=? WHERE id=?",(hashnew,now(),cid))
            resp=signed({"esito":"OK","coin_ids":[p[0] for p in parsed],"request_id":request_id,
                         "node":ID["fingerprint"]},b"OCCPQ_REDEEM_RECEIPT_V1")
        c.execute("INSERT INTO requests VALUES(?,?,?)",(request_id,json.dumps(resp),now()))
        c.commit(); return resp

# --- Governance ---
def gov_verify(obj,path):
    try:
        signer_pk=ub64(obj["signer_pk"]); sig=ub64(obj["signature"])
        core={k:v for k,v in obj.items() if k not in ("signature","signer_pk")}
        msg=b"OCCPQ_GOVERNANCE_V1|"+path.encode()+b"|"+canon(core)
        return (fp(signer_pk),signer_pk) if pq_verify(signer_pk,msg,sig) else (None,None)
    except Exception: return None,None
def _validate_reason(payload):
    reason=payload.get("reason")
    if reason is None: return
    if not isinstance(reason,str) or not (1<=len(reason)<=200) or any(ord(ch)<32 for ch in reason):
        raise ValueError("bad_reason")
def expire_proposals(c):
    c.execute("UPDATE proposals SET status='expired' WHERE status IN ('open','preparing') AND expires_at IS NOT NULL AND expires_at<=?",(now(),))
def _reserved_ranges(c,exclude_pid=None):
    ranges=[]
    for row in c.execute("SELECT id,payload FROM proposals WHERE type IN ('add_coins','replace_lost') AND status IN ('open','preparing')"):
        if exclude_pid and row["id"]==exclude_pid: continue
        try:
            p=json.loads(row["payload"])
            if p.get("coin_start") is not None and p.get("coin_end") is not None:
                ranges.append((int(p["coin_start"]),int(p["coin_end"])))
            elif p.get("coins"):
                ids=[int(x["id"]) for x in p["coins"]]; ranges.append((min(ids),max(ids)))
        except Exception: continue
    return ranges
def _share_rows(c,pid):
    return c.execute("SELECT * FROM issuance_shares WHERE proposal_id=? ORDER BY node_fp",(pid,)).fetchall()
def _prepared_summary(c,prop):
    payload=json.loads(prop["payload"] or "{}")
    prepared=[r["node_fp"] for r in _share_rows(c,prop["id"])]
    if prop["type"]=="replace_lost":
        preparer=payload.get("preparer_node_fp")
        return prepared,([] if preparer in prepared else [preparer])
    snapshot=payload.get("active_snapshot") or json.loads(prop["voter_snapshot"] or "[]")
    return prepared,[x for x in snapshot if x not in prepared]
def _valid_snapshot(c):
    rows=c.execute("SELECT id,fingerprint,version,status FROM coins WHERE status='valid' ORDER BY id").fetchall()
    coins=[{"id":r["id"],"fingerprint":r["fingerprint"],"version":r["version"],"status":r["status"]} for r in rows]
    digest=hashlib.sha256("\n".join(f"{x['id']}:{x['fingerprint']}:{x['version']}:{x['status']}" for x in coins).encode()).hexdigest()
    return coins,digest
def _validate_replace_lost(c,payload,exclude_pid=None):
    """Revoke/replace lost coins without changing valid supply.

    The draft partitions the CURRENT valid registry exactly into
    exempt ids (proved held elsewhere, e.g. the surviving phone) and
    revoked ids (lost seeds). Replacement fingerprints are prepared
    later only by the recipient operator node; draft contains none.
    A unique incident_id makes rerunning the same recovery impossible.
    """
    if payload.get("recovery_version")!=1: raise ValueError("bad_recovery_version")
    if payload.get("coins"): raise ValueError("draft_must_not_contain_coins")
    _validate_reason(payload)
    incident=str(payload.get("incident_id",""))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{7,80}",incident): raise ValueError("bad_incident_id")
    for row in c.execute("SELECT id,payload FROM proposals WHERE type='replace_lost' AND status IN ('preparing','open','executed')"):
        if exclude_pid and row["id"]==exclude_pid: continue
        try:
            if json.loads(row["payload"]).get("incident_id")==incident:
                raise ValueError("recovery_incident_already_used")
        except ValueError: raise
        except Exception: continue
    active={r["fingerprint"]:r for r in active_nodes(c)}
    snapshot=payload.get("active_snapshot",[])
    if not active or sorted(snapshot)!=sorted(active) or len(snapshot)!=len(set(snapshot)):
        raise ValueError("active_snapshot_mismatch")
    coins,digest=_valid_snapshot(c)
    if payload.get("valid_snapshot_hash")!=digest or int(payload.get("valid_count",-1))!=len(coins):
        raise ValueError("valid_snapshot_changed")
    try:
        exempt=[int(x) for x in payload.get("exempt_ids",[])]
        revoked=[int(x) for x in payload.get("revoked_ids",[])]
    except Exception: raise ValueError("bad_recovery_ids")
    if exempt!=sorted(set(exempt)) or revoked!=sorted(set(revoked)) or not revoked:
        raise ValueError("bad_recovery_ids")
    if set(exempt)&set(revoked) or sorted(exempt+revoked)!=[x["id"] for x in coins]:
        raise ValueError("recovery_partition_mismatch")
    if int(payload.get("exempt_count",-1))!=len(exempt) or int(payload.get("revoked_count",-1))!=len(revoked):
        raise ValueError("bad_recovery_counts")
    amount=int(payload.get("replacement_amount",-1))
    if amount!=len(revoked) or amount<=0 or amount>10000: raise ValueError("bad_replacement_amount")
    preparer=payload.get("preparer_node_fp")
    if preparer not in active: raise ValueError("preparer_not_active")
    node=active[preparer]
    if not node["payment_kem_pk"]: raise ValueError("missing_payment_key")
    payfp=hashlib.sha256(node["payment_kem_pk"]).hexdigest()[:16]
    if payload.get("recipient_payment_fingerprint")!=payfp: raise ValueError("payment_key_mismatch")
    start=int(payload.get("coin_start",0)); end=int(payload.get("coin_end",0))
    if start<int(meta_get(c,"next_coin_id","1")) or end!=start+amount-1: raise ValueError("bad_coin_range")
    if c.execute("SELECT 1 FROM coins WHERE id BETWEEN ? AND ?",(start,end)).fetchone():
        raise ValueError("coin_id_conflict")
    for a,b in _reserved_ranges(c,exclude_pid=exclude_pid):
        if start<=b and a<=end: raise ValueError("coin_id_reserved_by_open_proposal")
    # No overlapping recovery may lock/revoke the same snapshot coins.
    wanted=set(exempt+revoked)
    for row in c.execute("SELECT id,payload FROM proposals WHERE type='replace_lost' AND status IN ('preparing','open')"):
        if exclude_pid and row["id"]==exclude_pid: continue
        try:
            other=json.loads(row["payload"])
            if wanted & (set(other.get("exempt_ids",[]))|set(other.get("revoked_ids",[]))):
                raise ValueError("recovery_overlap")
        except ValueError: raise
        except Exception: continue
    return coins,digest
def _validate_add_coins_draft(c,payload):
    """Version 3: proposer creates only an issuance intent. It contains
    allocations, never coin fingerprints/seeds: every operator later
    generates and signs only their own share (prepare-share)."""
    if payload.get("distribution_version")!=3: raise ValueError("legacy_add_coins_disabled")
    if payload.get("coins"): raise ValueError("draft_must_not_contain_coins")
    _validate_reason(payload)
    requested=int(payload.get("requested_amount",0)); issued=int(payload.get("issued_amount",0))
    remainder=int(payload.get("unissued_remainder",-1)); shares=payload.get("shares",[])
    active={r["fingerprint"]:r for r in active_nodes(c)}
    snapshot=payload.get("active_snapshot",[])
    if not active or sorted(snapshot)!=sorted(active) or len(snapshot)!=len(set(snapshot)):
        raise ValueError("active_snapshot_mismatch")
    per=requested//len(active)
    if requested<=0 or requested>10000 or per<=0 or issued!=per*len(active) or remainder!=requested-issued:
        raise ValueError("bad_distribution")
    start=int(payload.get("coin_start",0)); end=int(payload.get("coin_end",0))
    if start<int(meta_get(c,"next_coin_id","1")) or end!=start+issued-1: raise ValueError("bad_coin_range")
    if not isinstance(shares,list) or len(shares)!=len(active): raise ValueError("bad_shares")
    seen=set(); cursor=start
    for share in sorted(shares,key=lambda x:str(x.get("node_fp",""))):
        nfp=share.get("node_fp")
        if nfp in seen or nfp not in active or share.get("coins"): raise ValueError("bad_shares")
        seen.add(nfp); node=active[nfp]
        if not node["payment_kem_pk"]: raise ValueError("missing_payment_key")
        payfp=hashlib.sha256(node["payment_kem_pk"]).hexdigest()[:16]
        if share.get("payment_key_fingerprint")!=payfp: raise ValueError("payment_key_mismatch")
        if int(share.get("amount",-1))!=per or int(share.get("coin_start",0))!=cursor or int(share.get("coin_end",0))!=cursor+per-1:
            raise ValueError("bad_shares")
        cursor+=per
    if seen!=set(active) or cursor!=end+1: raise ValueError("bad_shares")
    if c.execute("SELECT 1 FROM coins WHERE id BETWEEN ? AND ?",(start,end)).fetchone():
        raise ValueError("coin_id_conflict")
    for a,b in _reserved_ranges(c):
        if start<=b and a<=end: raise ValueError("coin_id_reserved_by_open_proposal")
def validate_proposal(c,typ,payload):
    if typ=="join":
        spk,kpk=ub64(payload["sign_pk"]),ub64(payload["kem_pk"])
        if len(spk)!=2080 or len(kpk)!=1088 or fp(spk)!=payload["fingerprint"]: raise ValueError("bad_join")
        if payload.get("payment_kem_pk") and len(ub64(payload["payment_kem_pk"]))!=1088: raise ValueError("bad_payment_key")
        if not re.fullmatch(r"[0-9a-f]{32}",payload["fingerprint"]): raise ValueError("bad_fp")
        if len(payload.get("url",""))>300 or len(payload.get("name",""))>80: raise ValueError("bad_join")
    elif typ=="exclude":
        if not re.fullmatch(r"[0-9a-f]{32}",str(payload.get("fingerprint",""))): raise ValueError("bad_fp")
        if not c.execute("SELECT 1 FROM nodes WHERE fingerprint=? AND status='active'",
                         (payload["fingerprint"],)).fetchone(): raise ValueError("unknown_node")
        _validate_reason(payload)
    elif typ=="add_coins":
        _validate_add_coins_draft(c,payload)
    elif typ=="replace_lost":
        _validate_replace_lost(c,payload)
    else: raise ValueError("unknown_proposal_type")
def threshold_for(typ,snapshot):
    n=len(snapshot)
    return (2*n+2)//3 if typ in ("add_coins","replace_lost") else n//2+1  # ceil(2n/3) / majority
def execute_proposal(c,prop):
    payload=json.loads(prop["payload"]); typ=prop["type"]; result={}
    snapshot=json.loads(prop["voter_snapshot"] or "[]")
    if typ=="join":
        spk,kpk=ub64(payload["sign_pk"]),ub64(payload["kem_pk"])
        pay=ub64(payload["payment_kem_pk"]) if payload.get("payment_kem_pk") else None
        existing=c.execute("SELECT * FROM nodes WHERE fingerprint=?",(payload["fingerprint"],)).fetchone()
        first=not (existing and existing["endowment_issued"])
        c.execute("""INSERT INTO nodes(fingerprint,name,url,sign_pk,kem_pk,status,joined,endowment_issued,payment_kem_pk)
          VALUES(?,?,?,?,?,'active',?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET
          name=excluded.name,url=excluded.url,sign_pk=excluded.sign_pk,kem_pk=excluded.kem_pk,
          status='active',payment_kem_pk=COALESCE(excluded.payment_kem_pk,nodes.payment_kem_pk)""",
          (payload["fingerprint"],payload.get("name","node"),payload.get("url",""),spk,kpk,now(),
           1 if first else existing["endowment_issued"],pay))
        epoch=int(meta_get(c,"membership_epoch","1"))+1; meta_set(c,"membership_epoch",epoch)
        result={"joined":payload["fingerprint"],"membership_epoch":epoch,"endowment":0}
        if first:
            end=c.execute("SELECT * FROM endowments WHERE fingerprint=?",(payload["fingerprint"],)).fetchone()
            if end: start,end_id=end["coin_start"],end["coin_end"]
            else:
                start=int(meta_get(c,"next_coin_id","1")); end_id=start+ENDOWMENT-1
                meta_set(c,"next_coin_id",end_id+1)
                issuer=min(snapshot) if snapshot else ID["fingerprint"]
                c.execute("INSERT OR IGNORE INTO endowments VALUES(?,?,?,?,NULL,?)",
                          (payload["fingerprint"],start,end_id,issuer,now()))
            issuer=min(snapshot) if snapshot else ID["fingerprint"]
            result.update({"endowment":ENDOWMENT,"coin_start":start,"coin_end":end_id,"issuer_fp":issuer})
            if issuer==ID["fingerprint"]:
                issue_endowment(c,payload,start,end_id)
    elif typ=="exclude":
        c.execute("UPDATE nodes SET status='excluded' WHERE fingerprint=?",(payload["fingerprint"],))
        epoch=int(meta_get(c,"membership_epoch","1"))+1; meta_set(c,"membership_epoch",epoch)
        result={"excluded":payload["fingerprint"],"membership_epoch":epoch}
    elif typ=="add_coins":
        if payload.get("distribution_version")==3:
            prepared,missing=_prepared_summary(c,prop)
            if missing: raise ValueError("shares_incomplete")
            if sorted(payload.get("active_snapshot",[]))!=sorted(r["fingerprint"] for r in active_nodes(c)):
                raise ValueError("snapshot_changed")
            coins=[]
            for row in _share_rows(c,prop["id"]):
                coins.extend(json.loads(row["payload"])["coins"])
            payload={**payload,"coins":sorted(coins,key=lambda x:int(x["id"]))}
        added=[]
        for item in payload["coins"]:
            cid=int(item["id"]); fin=item["fingerprint"].lower()
            row=c.execute("SELECT * FROM coins WHERE id=?",(cid,)).fetchone()
            if row: raise ValueError("coin_id_conflict")
            if c.execute("SELECT 1 FROM coins WHERE fingerprint=?",(fin,)).fetchone():
                raise ValueError("coin_fingerprint_conflict")
            c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,1)",
                      (cid,fin,now()))
            added.append(cid)
            meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),cid+1))
        result={"added":added,"requested_amount":payload.get("requested_amount",len(added)),
                "issued_amount":payload.get("issued_amount",len(added)),
                "unissued_remainder":payload.get("unissued_remainder",0),
                "shares":[{"node_fp":x.get("node_fp"),"amount":x.get("amount"),
                           "coin_start":x.get("coin_start"),"coin_end":x.get("coin_end")} for x in payload.get("shares",[])]}
    elif typ=="replace_lost":
        _validate_replace_lost(c,payload,exclude_pid=prop["id"])
        prepared,missing=_prepared_summary(c,prop)
        if missing: raise ValueError("replacement_incomplete")
        share_row=c.execute("SELECT payload FROM issuance_shares WHERE proposal_id=? AND node_fp=?",
                            (prop["id"],payload["preparer_node_fp"])).fetchone()
        if not share_row: raise ValueError("replacement_incomplete")
        replacement=json.loads(share_row["payload"]).get("coins",[])
        ids=[int(x["id"]) for x in replacement]
        if ids!=list(range(int(payload["coin_start"]),int(payload["coin_end"])+1)):
            raise ValueError("bad_replacement")
        supply_before=c.execute("SELECT COUNT(*) n FROM coins WHERE status='valid'").fetchone()["n"]
        for cid in payload["revoked_ids"]:
            row=c.execute("SELECT * FROM coins WHERE id=? AND status='valid'",(cid,)).fetchone()
            if not row: raise ValueError("revoked_coin_not_valid")
            c.execute("INSERT OR IGNORE INTO used_fingerprints VALUES(?,?,?)",
                      (row["fingerprint"],cid,row["version"]))
            c.execute("UPDATE coins SET status='revoked',version=version+1,updated=? WHERE id=?",(now(),cid))
            c.execute("DELETE FROM reservation_coins WHERE coin_id=?",(cid,))
        added=[]
        for item in replacement:
            cid=int(item["id"]); fin=str(item["fingerprint"]).lower()
            if c.execute("SELECT 1 FROM coins WHERE id=? OR fingerprint=?",(cid,fin)).fetchone() \
               or c.execute("SELECT 1 FROM used_fingerprints WHERE fingerprint=?",(fin,)).fetchone():
                raise ValueError("replacement_conflict")
            c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,1)",(cid,fin,now()))
            added.append(cid)
            meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),cid+1))
        supply_after=c.execute("SELECT COUNT(*) n FROM coins WHERE status='valid'").fetchone()["n"]
        if supply_after!=supply_before: raise ValueError("supply_changed")
        payload={**payload,"coins":sorted(replacement,key=lambda x:int(x["id"]))}
        result={"incident_id":payload["incident_id"],"revoked_count":len(payload["revoked_ids"]),
                "exempt_count":len(payload["exempt_ids"]),"replaced_count":len(added),
                "replacement_coin_start":added[0],"replacement_coin_end":added[-1],
                "recipient_payment_fingerprint":payload["recipient_payment_fingerprint"],
                "valid_supply_before":supply_before,"valid_supply_after":supply_after,
                "supply_unchanged":True}
    c.execute("UPDATE proposals SET status='executed',result=? WHERE id=?",(json.dumps(result),prop["id"]))
    event={"kind":"governance_executed","event_id":f"gov-exec:{prop['id']}","proposal_id":prop["id"],
           "type":typ,"payload":payload,"result":result,
           "issuance_shares":[json.loads(r["payload"]) for r in _share_rows(c,prop["id"])] if typ in ("add_coins","replace_lost") else [],
           "snapshot":{"coins":[{"id":r["id"],"fingerprint":r["fingerprint"],"version":r["version"],"status":r["status"]}
                                 for r in c.execute("SELECT * FROM coins")],
                       "nodes":[{"fingerprint":r["fingerprint"],"name":r["name"],"url":r["url"],
                                 "sign_pk":b64(r["sign_pk"]),"kem_pk":b64(r["kem_pk"]),"status":r["status"],
                                 "payment_kem_pk":b64(r["payment_kem_pk"]) if r["payment_kem_pk"] else None,
                                 "endowment_issued":r["endowment_issued"]}
                                for r in c.execute("SELECT * FROM nodes")],
                       "next_coin_id":int(meta_get(c,"next_coin_id","1"))}}
    enqueue_all(c,"replicate",event,event["event_id"],include_excluded=True)
    return result
def issue_endowment(c,payload,start,end_id):
    existing=c.execute("SELECT * FROM endowments WHERE fingerprint=?",(payload["fingerprint"],)).fetchone()
    if existing and existing["sealed"]: return
    seeds=[secrets.token_hex(32) for _ in range(start,end_id+1)]
    fins=[sha512(s.encode()) for s in seeds]; ids=list(range(start,end_id+1))
    for cid,fin in zip(ids,fins):
        row=c.execute("SELECT * FROM coins WHERE id=?",(cid,)).fetchone()
        if row and row["fingerprint"]!=fin: raise ValueError("endowment_id_conflict")
        if not row:
            c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,1)",(cid,fin,now()))
    sealed=None
    if payload.get("payment_kem_pk"):
        text="\n".join(f"{i}//{s}" for i,s in zip(ids,seeds))+"\n"
        sealed=seal_endowment(ub64(payload["payment_kem_pk"]),text.encode())
    c.execute("INSERT OR REPLACE INTO endowments VALUES(?,?,?,?,?,?)",
              (payload["fingerprint"],start,end_id,ID["fingerprint"],sealed,now()))
    event={"kind":"endowment","event_id":f"endowment:{payload['fingerprint']}",
           "fingerprint":payload["fingerprint"],"coin_ids":ids,"fingerprints":fins,
           "issuer_fp":ID["fingerprint"],"sealed":sealed}
    enqueue_all(c,"replicate",event,event["event_id"],include_excluded=True)
def apply_executed(c,event):
    typ,payload,result=event["type"],event["payload"],event.get("result",{})
    _epoch_before=int(meta_get(c,"membership_epoch","1"))
    if result.get("membership_epoch"):
        meta_set(c,"membership_epoch",max(_epoch_before,result["membership_epoch"]))
    if typ=="join":
        spk,kpk=ub64(payload["sign_pk"]),ub64(payload["kem_pk"])
        pay=ub64(payload["payment_kem_pk"]) if payload.get("payment_kem_pk") else None
        existing=c.execute("SELECT * FROM nodes WHERE fingerprint=?",(payload["fingerprint"],)).fetchone()
        # Do not resurrect a node excluded after this event was created if epoch is older.
        if existing and existing["status"]=="excluded" and result.get("membership_epoch",0)<int(meta_get(c,"membership_epoch","1")):
            pass
        else:
            c.execute("""INSERT INTO nodes(fingerprint,name,url,sign_pk,kem_pk,status,joined,endowment_issued,payment_kem_pk)
              VALUES(?,?,?,?,?,'active',?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET
              name=excluded.name,url=excluded.url,status='active',
              payment_kem_pk=COALESCE(excluded.payment_kem_pk,nodes.payment_kem_pk)""",
              (payload["fingerprint"],payload.get("name","node"),payload.get("url",""),spk,kpk,now(),
               1 if result.get("endowment") else 0,pay))
        if result.get("endowment"):
            c.execute("INSERT OR IGNORE INTO endowments VALUES(?,?,?,?,NULL,?)",
              (payload["fingerprint"],result["coin_start"],result["coin_end"],result.get("issuer_fp",""),now()))
            meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),result["coin_end"]+1))
            c.execute("UPDATE nodes SET endowment_issued=1 WHERE fingerprint=?",(payload["fingerprint"],))
    elif typ=="exclude":
        c.execute("UPDATE nodes SET status='excluded' WHERE fingerprint=?",(payload["fingerprint"],))
    elif typ=="add_coins":
        for share in event.get("issuance_shares",[]):
            c.execute("INSERT OR IGNORE INTO issuance_shares VALUES(?,?,?,?)",
                      (event["proposal_id"],share["node_fp"],json.dumps(share),now()))
        coins=payload.get("coins") or [x for sh in event.get("issuance_shares",[]) for x in sh.get("coins",[])]
        for item in coins:
            cid=int(item["id"]); fin=item["fingerprint"].lower()
            if not c.execute("SELECT 1 FROM coins WHERE id=?",(cid,)).fetchone():
                c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,1)",(cid,fin,now()))
            meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),cid+1))
    elif typ=="replace_lost":
        for share in event.get("issuance_shares",[]):
            c.execute("INSERT OR IGNORE INTO issuance_shares VALUES(?,?,?,?)",
                      (event["proposal_id"],share["node_fp"],json.dumps(share),now()))
        for cid in payload.get("revoked_ids",[]):
            row=c.execute("SELECT * FROM coins WHERE id=?",(cid,)).fetchone()
            if row and row["status"]!="revoked":
                c.execute("INSERT OR IGNORE INTO used_fingerprints VALUES(?,?,?)",
                          (row["fingerprint"],cid,row["version"]))
                c.execute("UPDATE coins SET status='revoked',version=version+1,updated=? WHERE id=?",(now(),cid))
                c.execute("DELETE FROM reservation_coins WHERE coin_id=?",(cid,))
        coins=payload.get("coins") or [x for sh in event.get("issuance_shares",[]) for x in sh.get("coins",[])]
        for item in coins:
            cid=int(item["id"]); fin=str(item["fingerprint"]).lower()
            if not c.execute("SELECT 1 FROM coins WHERE id=?",(cid,)).fetchone():
                c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,1)",(cid,fin,now()))
            meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),cid+1))
    snap=event.get("snapshot") or {}
    for x in snap.get("coins",[]):
        row=c.execute("SELECT * FROM coins WHERE id=?",(x["id"],)).fetchone()
        if not row:
            c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,?,?,?)",
                      (x["id"],x["fingerprint"],x.get("status","valid"),now(),x["version"]))
        elif x["version"]>row["version"] or (x["version"]==row["version"] and x.get("status")=="revoked" and row["status"]!="revoked"):
            c.execute("UPDATE coins SET fingerprint=?,version=?,status=?,updated=? WHERE id=?",
                      (x["fingerprint"],max(x["version"],row["version"]),x.get("status","valid"),now(),x["id"]))
    for n in (snap.get("nodes",[]) if result.get("membership_epoch",0)>=_epoch_before else []):
        if n["fingerprint"]==ID["fingerprint"]: continue
        pay=ub64(n["payment_kem_pk"]) if n.get("payment_kem_pk") else None
        c.execute("""INSERT INTO nodes(fingerprint,name,url,sign_pk,kem_pk,status,joined,endowment_issued,payment_kem_pk)
          VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET name=excluded.name,url=excluded.url,
          sign_pk=excluded.sign_pk,kem_pk=excluded.kem_pk,status=excluded.status,
          payment_kem_pk=COALESCE(excluded.payment_kem_pk,nodes.payment_kem_pk),
          endowment_issued=MAX(nodes.endowment_issued,excluded.endowment_issued)""",
          (n["fingerprint"],n["name"],n["url"],ub64(n["sign_pk"]),ub64(n["kem_pk"]),n["status"],now(),n["endowment_issued"],pay))
    if snap.get("next_coin_id"):
        meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),snap["next_coin_id"]))
    prop=c.execute("SELECT * FROM proposals WHERE id=?",(event["proposal_id"],)).fetchone()
    if prop and prop["status"]!="executed":
        c.execute("UPDATE proposals SET status='executed',result=? WHERE id=?",
                  (json.dumps(result),event["proposal_id"]))
# --- Operator email notification for governance votes ---
def _notify_configured():
    return bool(OPERATOR_EMAIL and SMTP_HOST and SMTP_FROM and
                SMTP_TLS in ("starttls","ssl","none"))
def queue_proposal_notification(c,pid,typ,snapshot,threshold,expires,kind="proposal"):
    """Queue one email (+ expiry reminder) iff this node is in snapshot.
    Add-coins v3 first queues kind=prepare, then kind=proposal when all
    self-generated shares make it votable. Dedupe is the notifications
    primary key, so gossip duplicates cannot send twice."""
    if not OPERATOR_EMAIL or ID["fingerprint"] not in snapshot: return
    cur=c.execute("INSERT OR IGNORE INTO notifications(proposal_id,kind,recipient,next_try,created) VALUES(?,?,?,?,?)",
              (pid,kind,OPERATOR_EMAIL,now(),now()))
    if cur.rowcount: _notify_wake.set()
    if kind=="proposal" and NOTIFY_REMINDER_HOURS>0:
        remind=max(now(),int(expires)-NOTIFY_REMINDER_HOURS*3600)
        if remind<int(expires):
            c.execute("INSERT OR IGNORE INTO notifications(proposal_id,kind,recipient,next_try,created) VALUES(?,?,?,?,?)",
                      (pid,"reminder",OPERATOR_EMAIL,remind,now()))
def _proposal_summary(prop):
    payload=json.loads(prop["payload"] or "{}"); typ=prop["type"]
    lines=[f"Proposal type: {typ}",f"Proposal ID: {prop['id']}",
           f"Proposer node: {prop['proposer_fp']}",
           f"Votes needed: {prop['threshold']} of {len(json.loads(prop['voter_snapshot'] or '[]'))} eligible voters",
           "Deadline (UTC): "+datetime.fromtimestamp(prop["expires_at"],timezone.utc).isoformat(),
           f"This node: {ID['name']} ({ID['fingerprint']})"]
    if payload.get("reason"): lines.append(f"Reason: {str(payload['reason'])[:200]}")
    if typ=="join":
        lines += [f"Candidate: {str(payload.get('name',''))[:80]}",
                  f"Candidate fingerprint: {payload.get('fingerprint','')}",
                  f"Candidate URL: {str(payload.get('url',''))[:300]}"]
    elif typ=="exclude":
        lines.append(f"Node to exclude: {payload.get('fingerprint','')}")
    elif typ=="add_coins":
        coins=payload.get("coins",[])
        if payload.get("distribution_version") in (2,3):
            lines += [f"Requested amount: {payload.get('requested_amount')}",
                      f"Issued amount: {payload.get('issued_amount')} (equal shares among {len(payload.get('shares',[]))} active nodes)",
                      f"Unissued remainder: {payload.get('unissued_remainder')} (not created)",
                      f"Coin ids: {payload.get('coin_start','?')}-{payload.get('coin_end','?')}"]
            if payload.get("distribution_version")==3:
                with db() as c: prepared,missing=_prepared_summary(c,prop)
                lines.append(f"Self-generated shares prepared: {len(prepared)}/{len(prepared)+len(missing)}; missing: {', '.join(x[:8] for x in missing) or 'none'}")
            for sh in payload.get("shares",[]):
                lines.append(f"Share {sh.get('name','node')} ({str(sh.get('node_fp',''))[:8]}): {sh.get('amount')} coins {sh.get('coin_start')}-{sh.get('coin_end')}, payment key {sh.get('payment_key_fingerprint','')}")
        else:
            lines += [f"New coins: {payload.get('amount',len(coins))}",
                      f"Coin ids: {payload.get('coin_start','?')}-{payload.get('coin_end','?')}",
                      f"Recipient payment-key fingerprint: {payload.get('payment_key_fingerprint','')}"]
    elif typ=="replace_lost":
        lines += [f"Recovery incident: {payload.get('incident_id','')}",
                  f"Valid snapshot: {payload.get('valid_count')} coins, hash {str(payload.get('valid_snapshot_hash',''))[:16]}",
                  f"Exempt (proved held elsewhere): {payload.get('exempt_count')}",
                  f"Revoked lost coins: {payload.get('revoked_count')}",
                  f"Replacement coins: {payload.get('replacement_amount')} ids {payload.get('coin_start')}-{payload.get('coin_end')}",
                  f"Recipient payment key: {payload.get('recipient_payment_fingerprint','')}",
                  "Valid supply unchanged: revoked count equals replacement count"]
    return lines
def send_notification_email(prop,kind,recipient):
    if not _notify_configured():
        raise RuntimeError("smtp_not_configured")
    msg=EmailMessage()
    label="Reminder: " if kind=="reminder" else ""
    action=("prepare your issuance/replacement share" if kind=="prepare" else "governance vote needed")
    msg["Subject"]=f"[OffChainCoin] {label}{action}: {prop['type']} {prop['id']}"
    msg["From"]=SMTP_FROM; msg["To"]=recipient
    msg.set_content("\n".join([
        ("A draft needs this operator to generate their share/replacement locally."
         if kind=="prepare" else "A governance proposal needs this node operator's vote."),
        "No vote has been cast automatically.", "",
        *_proposal_summary(prop), "",
        "Review on the node:",
        "  sudo python3 /opt/offchaincoin-pq/app/governance.py proposals",
        (f"  sudo python3 /opt/offchaincoin-pq/app/governance.py {'prepare-replacement' if prop['type']=='replace_lost' else 'prepare-share'} --proposal-id {prop['id']} --out ~/{'recovery-replacement.zip' if prop['type']=='replace_lost' else 'add-coins-share.zip'}"
         if kind=="prepare" else
         f"  sudo python3 /opt/offchaincoin-pq/app/governance.py vote --proposal-id {prop['id']} --approve"),
        "  (vote only after all shares are prepared)" if kind=="prepare" else "  (or --reject)", "",
        "This email contains no seeds, secret keys or payment public keys.",
    ])+"\n")
    if SMTP_TLS=="ssl":
        smtp=smtplib.SMTP_SSL(SMTP_HOST,SMTP_PORT,timeout=20,
                              context=ssl.create_default_context())
    else:
        smtp=smtplib.SMTP(SMTP_HOST,SMTP_PORT,timeout=20)
    try:
        smtp.ehlo()
        if SMTP_TLS=="starttls":
            smtp.starttls(context=ssl.create_default_context()); smtp.ehlo()
        if SMTP_USER:
            smtp.login(SMTP_USER,SMTP_PASSWORD)
        smtp.send_message(msg)
    finally:
        try: smtp.quit()
        except Exception: pass
def _worker_wait(event,delay,started,error_streak=0,min_interval=0.25):
    """Bounded worker sleep: never busy-loop on persistent errors.

    delay is time until next due row; error_streak adds exponential
    backoff (1s..60s + jitter) when a cycle raised (DB locked, bad
    row, SMTP/internal failure in bookkeeping). A minimum cycle
    interval yields CPU/health even with a large due backlog.
    """
    if error_streak:
        delay=max(delay,min(60,2**min(error_streak,6))+random.uniform(0,1))
    elapsed=time.time()-started
    wait=max(min_interval-elapsed,delay-elapsed,0.05)
    event.wait(wait); event.clear()
def notification_worker():
    errors=0
    while True:
        started=time.time(); _worker_state["notify_last"]=now()
        try:
            with lock,db() as c:
                rows=c.execute("SELECT * FROM notifications WHERE status='pending' AND next_try<=? ORDER BY next_try LIMIT 20",
                               (now(),)).fetchall()
                due=[dict(r) for r in rows]
            for item in due:
                with lock,db() as c:
                    prop=c.execute("SELECT * FROM proposals WHERE id=?",(item["proposal_id"],)).fetchone()
                    voted=prop and c.execute("SELECT 1 FROM votes WHERE proposal_id=? AND voter_fp=?",
                                             (item["proposal_id"],ID["fingerprint"])).fetchone()
                    snapshot=json.loads(prop["voter_snapshot"] or "[]") if prop else []
                    wanted=("preparing","open") if item["kind"]=="prepare" else ("open",)
                    expires=(prop["expires_at"] or 0) if prop else 0
                    if (not prop or prop["status"] not in wanted or expires<=now()
                            or ID["fingerprint"] not in snapshot or voted):
                        c.execute("UPDATE notifications SET status='skipped' WHERE proposal_id=? AND kind=?",
                                  (item["proposal_id"],item["kind"])); c.commit(); continue
                    prop=dict(prop)
                if not _notify_configured():
                    # Do not hammer SMTP/bookkeeping: retry hourly;
                    # configuring notify.env + restart wakes via due time.
                    with lock,db() as c:
                        c.execute("UPDATE notifications SET attempts=?,next_try=?,last_error='smtp_not_configured' WHERE proposal_id=? AND kind=?",
                                  (int(item["attempts"] or 0)+1,now()+3600,item["proposal_id"],item["kind"])); c.commit()
                    continue
                try:
                    send_notification_email(prop,item["kind"],item["recipient"])
                    with lock,db() as c:
                        c.execute("UPDATE notifications SET status='sent',sent_at=?,last_error=NULL WHERE proposal_id=? AND kind=?",
                                  (now(),item["proposal_id"],item["kind"])); c.commit()
                except Exception as e:
                    with lock,db() as c:
                        att=int(item["attempts"] or 0)+1
                        c.execute("UPDATE notifications SET attempts=?,next_try=?,last_error=? WHERE proposal_id=? AND kind=?",
                                  (att,now()+min(3600,60*(2**min(att,6)))+random.randint(0,30),type(e).__name__,
                                   item["proposal_id"],item["kind"])); c.commit()
            errors=0
        except Exception:
            errors+=1; _worker_state["notify_errors"]=errors
        try:
            with db(timeout=1) as c:
                r=c.execute("SELECT MIN(next_try) t FROM notifications WHERE status='pending'").fetchone()
            delay=30 if not r or r["t"] is None else max(1,min(30,int(r["t"] or now())-now()))
        except Exception: delay=30
        _worker_wait(_notify_wake,delay,started,errors)
def governance(path,obj,gossip=True):
    signer_fp,signer_pk=gov_verify(obj,path)
    if not signer_fp: return 403,{"esito":"KO","error":"bad_signature"}
    payload=obj.get("payload",{})
    with lock,db() as c:
        expire_proposals(c); c.commit()
        active=[r["fingerprint"] for r in active_nodes(c)]
        if path=="/governance/next-coin-id":
            if signer_fp not in active: return 403,{"esito":"KO","error":"proposer_not_active"}
            return 200,{"esito":"OK","next_coin_id":int(meta_get(c,"next_coin_id","1")),
                        "active_nodes":len(active)}
        if path=="/governance/coin-snapshot":
            if signer_fp not in active: return 403,{"esito":"KO","error":"proposer_not_active"}
            coins,digest=_valid_snapshot(c)
            return 200,signed({"esito":"OK","valid_count":len(coins),"valid_snapshot_hash":digest,
              "coins":coins,"next_coin_id":int(meta_get(c,"next_coin_id","1")),
              "reserved_ranges":[{"coin_start":a,"coin_end":b} for a,b in _reserved_ranges(c)],
              "active_snapshot":active},b"OCCPQ_COIN_SNAPSHOT_V1")
        if path=="/governance/register-payment-key":
            if signer_fp not in active: return 403,{"esito":"KO","error":"proposer_not_active"}
            node=c.execute("SELECT * FROM nodes WHERE fingerprint=?",(signer_fp,)).fetchone()
            if not node or node["sign_pk"]!=signer_pk: return 403,{"esito":"KO","error":"unknown_node"}
            try:
                pay=ub64(payload["payment_kem_pk"])
                if len(pay)!=1088: raise ValueError
            except Exception: return 400,{"esito":"KO","error":"bad_payment_key"}
            c.execute("UPDATE nodes SET payment_kem_pk=? WHERE fingerprint=?",(pay,signer_fp))
            if gossip:
                event={"kind":"payment_key_registered","event_id":f"paykey:{signer_fp}:{hashlib.sha256(pay).hexdigest()[:16]}","original":obj}
                enqueue_all(c,"governance",event,event["event_id"])
            c.commit()
            return 200,signed({"esito":"OK","node_fp":signer_fp,
              "payment_key_fingerprint":hashlib.sha256(pay).hexdigest()[:16]},b"OCCPQ_PAYMENT_KEY_V1")
        if path=="/governance/propose":
            typ=obj.get("type")
            if typ!="join" and signer_fp not in active: return 403,{"esito":"KO","error":"proposer_not_active"}
            if typ=="join" and signer_fp!=payload.get("fingerprint"): return 403,{"esito":"KO","error":"join_not_self_signed"}
            try: validate_proposal(c,typ,payload)
            except Exception: return 400,{"esito":"KO","error":"bad_proposal"}
            expires=int(obj.get("expires_at") or now()+PROPOSAL_TTL)
            if expires<=now() or expires>now()+30*24*3600: return 400,{"esito":"KO","error":"bad_expiry"}
            snapshot=[f for f in active if not (typ=="exclude" and f==payload.get("fingerprint"))]
            if not snapshot: return 400,{"esito":"KO","error":"no_eligible_voters"}
            threshold=threshold_for(typ,snapshot)
            core={k:v for k,v in obj.items() if k not in ("signature","signer_pk")}
            pid=hashlib.sha256(canon(core)).hexdigest()[:32]
            status="preparing" if typ in ("add_coins","replace_lost") else "open"
            existing=c.execute("SELECT * FROM proposals WHERE id=?",(pid,)).fetchone()
            if existing and (existing["payload"]!=json.dumps(payload) or existing["proposer_fp"]!=signer_fp):
                return 409,{"esito":"KO","error":"proposal_conflict"}
            c.execute("""INSERT OR IGNORE INTO proposals(id,type,payload,proposer_fp,status,created,expires_at,voter_snapshot,threshold)
              VALUES(?,?,?,?,?,?,?,?,?)""",
              (pid,typ,json.dumps(payload),signer_fp,status,now(),expires,json.dumps(snapshot),threshold))
            if gossip:
                event={"kind":"governance_proposal","event_id":f"gov-prop:{pid}","original":obj}
                enqueue_all(c,"governance",event,event["event_id"])
            queue_proposal_notification(c,pid,typ,snapshot,threshold,expires,
                kind="prepare" if typ in ("add_coins","replace_lost") else "proposal")
            prop=c.execute("SELECT * FROM proposals WHERE id=?",(pid,)).fetchone()
            prepared,missing=_prepared_summary(c,prop) if typ in ("add_coins","replace_lost") else ([],[])
            c.commit()
            return 200,{"esito":"OK","proposal_id":pid,"status":prop["status"],"active_nodes":len(active),
                        "votes_needed":threshold,"voter_snapshot":snapshot,"expires_at":expires,
                        "prepared_shares":prepared,"missing_shares":missing}
        if path=="/governance/prepare-share":
            pid=str(payload.get("proposal_id",""))
            prop=c.execute("SELECT * FROM proposals WHERE id=?",(pid,)).fetchone()
            if not prop: return 404,{"esito":"KO","error":"unknown_proposal"}
            if prop["type"]!="add_coins": return 400,{"esito":"KO","error":"not_add_coins"}
            draft=json.loads(prop["payload"])
            if draft.get("distribution_version")!=3: return 400,{"esito":"KO","error":"legacy_add_coins_disabled"}
            if prop["expires_at"] and prop["expires_at"]<=now():
                c.execute("UPDATE proposals SET status='expired' WHERE id=?",(pid,)); c.commit()
                return 400,{"esito":"KO","error":"proposal_expired"}
            if signer_fp not in active: return 403,{"esito":"KO","error":"proposer_not_active"}
            node=c.execute("SELECT * FROM nodes WHERE fingerprint=?",(signer_fp,)).fetchone()
            if not node or node["sign_pk"]!=signer_pk: return 403,{"esito":"KO","error":"unknown_node"}
            # The share is bound to draft, node, exact range and payment key.
            alloc=next((x for x in draft.get("shares",[]) if x.get("node_fp")==signer_fp),None)
            if not alloc or payload.get("node_fp")!=signer_fp: return 403,{"esito":"KO","error":"share_not_allocated_to_signer"}
            if sorted(draft.get("active_snapshot",[]))!=sorted(active):
                return 409,{"esito":"KO","error":"snapshot_changed"}
            if not node["payment_kem_pk"] or hashlib.sha256(node["payment_kem_pk"]).hexdigest()[:16]!=alloc.get("payment_key_fingerprint") \
               or payload.get("payment_key_fingerprint")!=alloc.get("payment_key_fingerprint"):
                return 409,{"esito":"KO","error":"payment_key_mismatch"}
            if int(payload.get("coin_start",0))!=int(alloc["coin_start"]) or int(payload.get("coin_end",0))!=int(alloc["coin_end"]) \
               or int(payload.get("amount",-1))!=int(alloc["amount"]):
                return 400,{"esito":"KO","error":"share_range_mismatch"}
            coins=payload.get("coins",[])
            try:
                ids=[int(x["id"]) for x in coins]; fins=[str(x["fingerprint"]).lower() for x in coins]
            except Exception: return 400,{"esito":"KO","error":"bad_share"}
            if ids!=list(range(int(alloc["coin_start"]),int(alloc["coin_end"])+1)) \
               or len(set(fins))!=len(fins) or any(not re.fullmatch(r"[0-9a-f]{128}",f) for f in fins):
                return 400,{"esito":"KO","error":"bad_share"}
            canonical_share={"proposal_id":pid,"node_fp":signer_fp,"amount":int(alloc["amount"]),
              "coin_start":int(alloc["coin_start"]),"coin_end":int(alloc["coin_end"]),
              "payment_key_fingerprint":alloc["payment_key_fingerprint"],
              "coins":[{"id":i,"fingerprint":f} for i,f in zip(ids,fins)]}
            existing=c.execute("SELECT * FROM issuance_shares WHERE proposal_id=? AND node_fp=?",(pid,signer_fp)).fetchone()
            if existing:
                if json.loads(existing["payload"])!=canonical_share:
                    return 409,{"esito":"KO","error":"share_conflict"}
                prepared,missing=_prepared_summary(c,prop)
                return 200,signed({"esito":"OK","proposal_id":pid,"node_fp":signer_fp,"status":prop["status"],
                  "prepared_shares":prepared,"missing_shares":missing,"duplicate":True},b"OCCPQ_PREPARE_SHARE_V1")
            if prop["status"]!="preparing":
                return 409,{"esito":"KO","error":"proposal_not_preparing","status":prop["status"]}
            for cid,fin in zip(ids,fins):
                if c.execute("SELECT 1 FROM coins WHERE id=? OR fingerprint=?",(cid,fin)).fetchone() \
                   or c.execute("SELECT 1 FROM used_fingerprints WHERE fingerprint=?",(fin,)).fetchone():
                    return 409,{"esito":"KO","error":"coin_id_or_fingerprint_conflict"}
            for row in c.execute("SELECT payload FROM issuance_shares"):
                other=json.loads(row["payload"]).get("coins",[])
                if {str(x["fingerprint"]).lower() for x in other}&set(fins):
                    return 409,{"esito":"KO","error":"coin_fingerprint_reserved"}
            c.execute("INSERT INTO issuance_shares VALUES(?,?,?,?)",(pid,signer_fp,json.dumps(canonical_share),now()))
            if gossip:
                event={"kind":"issuance_share","event_id":f"gov-share:{pid}:{signer_fp}","original":obj}
                enqueue_all(c,"governance",event,event["event_id"])
            prepared,missing=_prepared_summary(c,prop)
            status=prop["status"]
            if not missing:
                status="open"
                c.execute("UPDATE proposals SET status='open' WHERE id=? AND status='preparing'",(pid,))
                snapshot=json.loads(prop["voter_snapshot"] or "[]")
                queue_proposal_notification(c,pid,prop["type"],snapshot,prop["threshold"],prop["expires_at"],kind="proposal")
            c.commit()
            return 200,signed({"esito":"OK","proposal_id":pid,"node_fp":signer_fp,"status":status,
              "prepared_shares":prepared,"missing_shares":missing},b"OCCPQ_PREPARE_SHARE_V1")
        if path=="/governance/prepare-replacement":
            pid=str(payload.get("proposal_id",""))
            prop=c.execute("SELECT * FROM proposals WHERE id=?",(pid,)).fetchone()
            if not prop: return 404,{"esito":"KO","error":"unknown_proposal"}
            if prop["type"]!="replace_lost": return 400,{"esito":"KO","error":"not_replace_lost"}
            draft=json.loads(prop["payload"])
            if prop["expires_at"] and prop["expires_at"]<=now():
                c.execute("UPDATE proposals SET status='expired' WHERE id=?",(pid,)); c.commit()
                return 400,{"esito":"KO","error":"proposal_expired"}
            if signer_fp not in active: return 403,{"esito":"KO","error":"proposer_not_active"}
            node=c.execute("SELECT * FROM nodes WHERE fingerprint=?",(signer_fp,)).fetchone()
            if not node or node["sign_pk"]!=signer_pk: return 403,{"esito":"KO","error":"unknown_node"}
            if draft.get("preparer_node_fp")!=signer_fp or payload.get("node_fp")!=signer_fp:
                return 403,{"esito":"KO","error":"replacement_not_allocated_to_signer"}
            if sorted(draft.get("active_snapshot",[]))!=sorted(active):
                return 409,{"esito":"KO","error":"snapshot_changed"}
            try: _validate_replace_lost(c,draft,exclude_pid=pid)
            except Exception as e: return 409,{"esito":"KO","error":str(e)}
            if not node["payment_kem_pk"] or hashlib.sha256(node["payment_kem_pk"]).hexdigest()[:16]!=draft.get("recipient_payment_fingerprint") \
               or payload.get("payment_key_fingerprint")!=draft.get("recipient_payment_fingerprint"):
                return 409,{"esito":"KO","error":"payment_key_mismatch"}
            if int(payload.get("coin_start",0))!=int(draft["coin_start"]) or int(payload.get("coin_end",0))!=int(draft["coin_end"]) \
               or int(payload.get("amount",-1))!=int(draft["replacement_amount"]):
                return 400,{"esito":"KO","error":"replacement_range_mismatch"}
            coins=payload.get("coins",[])
            try:
                ids=[int(x["id"]) for x in coins]; fins=[str(x["fingerprint"]).lower() for x in coins]
            except Exception: return 400,{"esito":"KO","error":"bad_replacement"}
            if ids!=list(range(int(draft["coin_start"]),int(draft["coin_end"])+1)) \
               or len(set(fins))!=len(fins) or any(not re.fullmatch(r"[0-9a-f]{128}",f) for f in fins):
                return 400,{"esito":"KO","error":"bad_replacement"}
            canonical={"proposal_id":pid,"node_fp":signer_fp,"amount":int(draft["replacement_amount"]),
              "coin_start":int(draft["coin_start"]),"coin_end":int(draft["coin_end"]),
              "payment_key_fingerprint":draft["recipient_payment_fingerprint"],
              "coins":[{"id":i,"fingerprint":f} for i,f in zip(ids,fins)]}
            existing=c.execute("SELECT * FROM issuance_shares WHERE proposal_id=? AND node_fp=?",(pid,signer_fp)).fetchone()
            if existing:
                if json.loads(existing["payload"])!=canonical:
                    return 409,{"esito":"KO","error":"replacement_conflict"}
                prepared,missing=_prepared_summary(c,prop)
                return 200,signed({"esito":"OK","proposal_id":pid,"node_fp":signer_fp,"status":prop["status"],
                  "prepared_shares":prepared,"missing_shares":missing,"duplicate":True},b"OCCPQ_PREPARE_REPLACEMENT_V1")
            if prop["status"]!="preparing":
                return 409,{"esito":"KO","error":"proposal_not_preparing","status":prop["status"]}
            for cid,fin in zip(ids,fins):
                if c.execute("SELECT 1 FROM coins WHERE id=? OR fingerprint=?",(cid,fin)).fetchone() \
                   or c.execute("SELECT 1 FROM used_fingerprints WHERE fingerprint=?",(fin,)).fetchone():
                    return 409,{"esito":"KO","error":"coin_id_or_fingerprint_conflict"}
            for row in c.execute("SELECT payload FROM issuance_shares"):
                other=json.loads(row["payload"]).get("coins",[])
                if {str(x["fingerprint"]).lower() for x in other}&set(fins):
                    return 409,{"esito":"KO","error":"coin_fingerprint_reserved"}
            c.execute("INSERT INTO issuance_shares VALUES(?,?,?,?)",(pid,signer_fp,json.dumps(canonical),now()))
            if gossip:
                event={"kind":"replacement_share","event_id":f"gov-replacement:{pid}:{signer_fp}","original":obj}
                enqueue_all(c,"governance",event,event["event_id"])
            prepared,missing=_prepared_summary(c,prop); status="open"
            c.execute("UPDATE proposals SET status='open' WHERE id=? AND status='preparing'",(pid,))
            snapshot=json.loads(prop["voter_snapshot"] or "[]")
            queue_proposal_notification(c,pid,prop["type"],snapshot,prop["threshold"],prop["expires_at"],kind="proposal")
            c.commit()
            return 200,signed({"esito":"OK","proposal_id":pid,"node_fp":signer_fp,"status":status,
              "prepared_shares":prepared,"missing_shares":missing},b"OCCPQ_PREPARE_REPLACEMENT_V1")
        if path=="/governance/vote":
            prop=c.execute("SELECT * FROM proposals WHERE id=?",(obj.get("proposal_id"),)).fetchone()
            if not prop: return 404,{"esito":"KO","error":"unknown_proposal"}
            if prop["status"]=="preparing":
                prepared,missing=_prepared_summary(c,prop)
                return 409,{"esito":"KO","error":"replacement_incomplete" if prop["type"]=="replace_lost" else "shares_incomplete","status":"preparing",
                            "prepared_shares":prepared,"missing_shares":missing}
            if prop["status"]!="open":
                return 200,{"esito":"OK","status":prop["status"],"result":json.loads(prop["result"] or "{}")}
            if prop["expires_at"] and prop["expires_at"]<=now():
                c.execute("UPDATE proposals SET status='expired' WHERE id=?",(prop["id"],)); c.commit()
                return 400,{"esito":"KO","error":"proposal_expired"}
            snapshot=json.loads(prop["voter_snapshot"] or "[]")
            payload_p=json.loads(prop["payload"])
            if prop["type"]=="exclude" and signer_fp==payload_p.get("fingerprint"):
                return 403,{"esito":"KO","error":"excluded_node_cannot_vote"}
            if signer_fp not in snapshot: return 403,{"esito":"KO","error":"voter_not_in_snapshot"}
            if prop["type"]=="replace_lost":
                prepared,missing=_prepared_summary(c,prop)
                if missing: return 409,{"esito":"KO","error":"replacement_incomplete","missing_shares":missing}
                try: _validate_replace_lost(c,payload_p,exclude_pid=prop["id"])
                except Exception as e: return 409,{"esito":"KO","error":str(e)}
            if prop["type"]=="add_coins" and payload_p.get("distribution_version")==3:
                prepared,missing=_prepared_summary(c,prop)
                if missing: return 409,{"esito":"KO","error":"shares_incomplete","missing_shares":missing}
                if sorted(payload_p.get("active_snapshot",[]))!=sorted(active):
                    return 409,{"esito":"KO","error":"snapshot_changed"}
            c.execute("INSERT OR REPLACE INTO votes VALUES(?,?,?)",
                      (prop["id"],signer_fp,1 if obj.get("approve",True) else 0))
            if gossip:
                event={"kind":"governance_vote","event_id":f"gov-vote:{prop['id']}:{signer_fp}:{1 if obj.get('approve',True) else 0}",
                       "original":obj}
                enqueue_all(c,"governance",event,event["event_id"])
            yes=c.execute("SELECT COUNT(*) n FROM votes WHERE proposal_id=? AND approve=1",(prop["id"],)).fetchone()["n"]
            needed=prop["threshold"] or threshold_for(prop["type"],snapshot); result=None
            if yes>=needed:
                try: result=execute_proposal(c,prop)
                except Exception as e:
                    c.execute("UPDATE proposals SET status='failed',result=? WHERE id=?",
                              (json.dumps({"error":str(e)[:120]}),prop["id"])); result={"error":str(e)[:120]}
            c.commit()
            return 200,signed({"esito":"OK","proposal_id":prop["id"],"yes":yes,
              "votes_needed":needed,"result":result},b"OCCPQ_GOVERNANCE_RECEIPT_V1")
    return 404,{"esito":"KO","error":"not_found"}
def apply_governance_event(event):
    kind=event.get("kind")
    if kind=="governance_proposal": return governance("/governance/propose",event["original"],gossip=False)
    if kind=="governance_vote": return governance("/governance/vote",event["original"],gossip=False)
    if kind=="payment_key_registered": return governance("/governance/register-payment-key",event["original"],gossip=False)
    if kind=="issuance_share": return governance("/governance/prepare-share",event["original"],gossip=False)
    if kind=="replacement_share": return governance("/governance/prepare-replacement",event["original"],gossip=False)
    raise ValueError("unknown_governance_event")

_last_prune=0
def prune_old_rows():
    """Bound DB/WAL growth: operational rows are not the registry.
    Coins/nodes/proposals/votes are kept; transient tables expire."""
    global _last_prune
    if now()-_last_prune<3600: return
    _last_prune=now()
    try:
        with lock,db() as c:
            c.execute("DELETE FROM attest_challenges WHERE expires<?",(now(),))
            c.execute("DELETE FROM attest_keys WHERE expires<?",(now(),))
            c.execute("DELETE FROM verify_cooldown WHERE updated<?",(now()-7*86400,))
            c.execute("DELETE FROM outbox WHERE sent=1 AND created<?",(now()-7*86400,))
            c.execute("DELETE FROM notifications WHERE status IN ('sent','skipped') AND created<?",(now()-30*86400,))
            c.execute("DELETE FROM preparations WHERE status IN ('committed','aborted','expired') AND created<?",(now()-30*86400,))
            c.execute("DELETE FROM requests WHERE created<?",(now()-30*86400,))
            c.execute("DELETE FROM seen_events WHERE created<?",(now()-90*86400,))
            c.commit()
            c.execute("PRAGMA wal_checkpoint(PASSIVE)")
    except Exception: pass
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception: pass

# --- Outbox worker ---
def outbox_worker():
    errors=0
    while True:
        started=time.time(); _worker_state["outbox_last"]=now(); prune_old_rows()
        try:
            with lock,db() as c:
                rows=c.execute("""SELECT o.*,n.url,n.kem_pk FROM outbox o LEFT JOIN nodes n
                  ON n.fingerprint=o.target_fp WHERE o.sent=0 AND COALESCE(o.next_try,0)<=?
                  ORDER BY o.id LIMIT 5""",(now(),)).fetchall()
                items=[dict(r) for r in rows]
            for it in items:
                ok=False
                try:
                    if it["url"]:
                        path="/internal/replicate" if it["kind"]=="replicate" else "/internal/governance"
                        resp=internal_call(it["url"],path,{"event":json.loads(it["payload"])},timeout=5,
                                           kem_pk=it.get("kem_pk"))
                        ok=resp.get("esito")=="OK"
                except Exception: ok=False
                with lock,db() as c:
                    if ok: c.execute("UPDATE outbox SET sent=1 WHERE id=?",(it["id"],))
                    else:
                        att=int(it["attempts"] or 0)+1
                        # Bounded exponential backoff to 1h + jitter.
                        # Missing URL (unknown/excluded target) retries
                        # hourly, not in a tight sign/DB loop.
                        backoff=3600 if not it["url"] else min(3600,30*(2**min(att,7)))
                        c.execute("UPDATE outbox SET attempts=?,next_try=? WHERE id=?",
                                  (att,now()+backoff+random.randint(0,30),it["id"]))
                    c.commit()
            errors=0
        except Exception:
            errors+=1; _worker_state["outbox_errors"]=errors
        try:
            with db(timeout=1) as c:
                r=c.execute("SELECT MIN(next_try) t FROM outbox WHERE sent=0").fetchone()
            delay=10 if not r or r["t"] is None else max(1,min(10,int(r["t"] or now())-now()))
        except Exception: delay=10
        # Enqueue sets the wake event inside the DB transaction, before
        # commit: the worker can wake, see nothing, and sleep past the
        # committed row. Cap the poll at 1s so gossip lag stays ~1s.
        _worker_wait(_outbox_wake,min(delay,1),started,errors)
def parse_multipart(body,ctype):
    m=re.search(r"boundary=(.+)$",ctype or "")
    if not m: raise ValueError("no boundary")
    boundary=m.group(1).strip().strip('"').encode(); fields={}
    for part in body.split(b"--"+boundary):
        if b"\r\n\r\n" not in part: continue
        head,data=part.split(b"\r\n\r\n",1)
        if data.endswith(b"\r\n"): data=data[:-2]
        nm=re.search(rb'name="([^"]+)"',head)
        if nm: fields[nm.group(1).decode()]=data
    return fields
def unzip_coins(data):
    z=zipfile.ZipFile(io.BytesIO(data))
    if z.namelist()!=["coins.txt"]: raise ValueError("bad_zip")
    info=z.getinfo("coins.txt")
    if info.file_size>2_000_000: raise ValueError("zip_too_large")
    return z.read("coins.txt").decode()

class H(BaseHTTPRequestHandler):
    timeout=10  # slow-loris guard: drop stalled sockets
    _body_tokens=0
    def finish(self):
        try: super().finish()
        finally:
            for _ in range(self._body_tokens): _body_sem.release()
            self._body_tokens=0
    def log_message(self,*a): pass
    def send_json(self,code,obj,headers=None):
        b=json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b)))
        for k,v in (headers or {}).items(): self.send_header(k,str(v))
        self.end_headers(); self.wfile.write(b)
    def client_ip(self):
        # X-Real-IP is set (overwritten) by our nginx reverse proxy on
        # loopback; trust it only from a loopback peer, never direct.
        peer=self.client_address[0]
        if peer in ("127.0.0.1","::1"):
            real=(self.headers.get("X-Real-IP") or "").strip()
            if real: return real
        return peer
    def rate_limited(self):
        # Direct loopback /health (operator + watchdog, no nginx
        # X-Real-IP) is never rate limited: health must stay observable
        # precisely when the node is under load.
        if (self.path=="/health" and self.client_address[0] in ("127.0.0.1","::1")
                and not self.headers.get("X-Real-IP")):
            return False
        cls=rate_class(self.path)
        if (rate_ok(cls+":"+self.client_ip(),RATE_LIMITS[cls])
                and global_rate_ok(cls)):
            return False
        self.send_json(429,{"esito":"KO","error":"rate_limited"},{"Retry-After":60})
        return True
    def do_GET(self):
        if self.rate_limited(): return
        if self.path=="/servers": self.send_json(200,servers_obj())
        elif self.path=="/time":
            # Signed server timestamp: wallet reclaim clock anchor.
            # Cached 5s: signing every unauthenticated GET at 46 ms
            # is a CPU amplifier; 5s granularity is ample here.
            global _time_cache
            if _time_cache[0]>=now()-5 and _time_cache[1] is not None:
                self.send_json(200,_time_cache[1])
            else:
                obj=signed({"esito":"OK","node":ID["fingerprint"],
                  "server_time":now(),"sign_pk":b64(ID["sign_pk"])},
                  b"OCCPQ_TIME_V1",public=True)
                _time_cache=(obj["server_time"],obj)
                self.send_json(200,obj)
        elif self.path=="/health":
            self.send_json(200,health_obj())
        elif self.path=="/governance/proposals":
            with lock,db() as c:
                expire_proposals(c); c.commit(); rows=[]
                for r in c.execute("SELECT id,type,payload,proposer_fp,status,result,expires_at,voter_snapshot,threshold FROM proposals ORDER BY created DESC LIMIT 100"):
                    row=dict(r)
                    try:
                        _pl=json.loads(row["payload"] or "{}")
                        for _k in ("exempt_ids","revoked_ids"):
                            if isinstance(_pl.get(_k),list):
                                _pl[_k+"_count"]=len(_pl.pop(_k))
                        row["payload"]=json.dumps(_pl)
                    except Exception: pass
                    if row["type"] in ("add_coins","replace_lost"):
                        prepared,missing=_prepared_summary(c,r)
                        row["prepared_shares"]=prepared; row["missing_shares"]=missing
                    rows.append(row)
            self.send_json(200,{"esito":"OK","proposals":rows})
        else: self.send_json(404,{"esito":"KO","error":"not_found"})
    def do_POST(self):
        if self.rate_limited(): return
        try: n=int(self.headers.get("Content-Length","0") or 0)
        except Exception: return self.send_json(400,{"esito":"KO","error":"bad_content_length"})
        # Multipart coin batches may reach ~2 MB (10k coins); JSON
        # governance/internal payloads are far smaller in practice.
        max_body=4_000_000 if self.path in ("/prepare","/riscatta") else 2_000_000
        if n<0: return self.send_json(400,{"esito":"KO","error":"bad_content_length"})
        if n>max_body: return self.send_json(413,{"esito":"KO","error":"too_large"})
        tokens=max(1,(n+999999)//1000000)
        acquired=0
        deadline=time.time()+2
        while acquired<tokens:
            if _body_sem.acquire(timeout=max(0,deadline-time.time())):
                acquired+=1
            else:
                for _ in range(acquired): _body_sem.release()
                return self.send_json(503,{"esito":"KO","error":"body_budget_busy"},
                                      {"Retry-After":2})
        self._body_tokens=tokens
        body=self.rfile.read(n) if n else b""
        if len(body)!=n:
            return self.send_json(400,{"esito":"KO","error":"truncated_body"})
        try:
            if self.path=="/handshake":
                self.send_json(200,signed({"esito":"OK","node":ID["fingerprint"],"name":ID["name"],
                  "sign_pk":b64(ID["sign_pk"]),"kem_pk":b64(ID["kem_pk"]),
                  "nonce":secrets.token_hex(32),"protocol":"OCCPQ2"},b"OCCPQ_HANDSHAKE_V1",public=True))
            elif self.path=="/attest/challenge":
                self.send_json(200,attest_challenge())
            elif self.path=="/attest/verify":
                code,resp=attest_verify(json.loads(body)); self.send_json(code,resp)
            elif self.path=="/avvia_riscatto":
                self.send_json(200,signed({"esito":"OK","node":ID["fingerprint"],
                  "session":secrets.token_hex(16)},b"OCCPQ_REDEEM_START_V1",public=True))
            elif self.path in ("/prepare","/riscatta"):
                f=parse_multipart(body,self.headers.get("Content-Type",""))
                rid=f.get("request_id",b"").decode().strip()
                if not re.fullmatch(r"[0-9a-fA-F-]{36}",rid): raise ValueError("bad request_id")
                _ch=(f.get("canonical_hash",b"").decode().strip().lower()
                     if self.path=="/prepare" else "")
                _g,_key_fp=attest_guard(self.headers,self.path,rid,_ch)
                if _g: return self.send_json(_g[0],_g[1])
                _cd=cooldown_check(_key_fp)
                if _cd: return self.send_json(_cd[0],_cd[1],{"Retry-After":_cd[1]["retry_after"]})
                if "sealed_payload" in f:
                    payload=open_sealed(f["sealed_payload"]).decode()
                elif ALLOW_LEGACY_PLAINTEXT and "file_zip" in f:
                    payload=unzip_coins(f["file_zip"])
                else:
                    return self.send_json(400,{"esito":"KO","error":"sealed_payload_required",
                      "detail":"coin seeds must be loop-KEM sealed to this validator; update the app"})
                if self.path=="/riscatta":
                    self.send_json(200,cooldown_record(_key_fp,redeem_legacy(rid,payload)))
                else:
                    participants=json.loads(f["participants"].decode())
                    chash=f["canonical_hash"].decode().strip().lower()
                    self.send_json(200,cooldown_record(_key_fp,
                        prepare(rid,participants,chash,payload)))
            elif self.path=="/abort":
                obj=unseal_obj(json.loads(body))
                self.send_json(200,abort_preparation(obj["request_id"],obj["participants"],
                    obj["canonical_hash"],obj["payload"]))
            elif self.path=="/commit":
                outer=json.loads(body)
                _g,_key_fp=attest_guard(self.headers,self.path,
                    outer.get("request_id",""),outer.get("canonical_hash",""))
                if _g: return self.send_json(_g[0],_g[1])
                # No cooldown gate on /commit: prepare is the gate;
                # blocking completion of an already-prepared quorum
                # would strand legitimate pending coins.
                obj=unseal_obj(outer)
                code,resp=coordinator_commit(obj["request_id"],obj["canonical_hash"],obj["participants"])
                self.send_json(code,cooldown_record(_key_fp,resp))
            elif self.path in ("/internal/status","/internal/commit","/internal/replicate","/internal/governance"):
                obj=unseal_obj(json.loads(body))
                # PQ verify (~43 ms) outside the global lock: holding it
                # during verify serialised every worker/handler behind
                # internal gossip. verify_internal only reads nodes.
                with db(timeout=2) as c:
                    sender=verify_internal(c,self.path,obj)
                if not sender:
                    return self.send_json(403,{"esito":"KO","error":"bad_internal_signature"})
                with lock,db() as c:
                    if self.path=="/internal/status":
                        st=prep_status(c,obj["request_id"]); c.commit()
                        return self.send_json(200,signed({"esito":"OK",**st},b"OCCPQ_INTERNAL_STATUS_V2"))
                    if self.path=="/internal/replicate":
                        event=obj["event"]; eid=event.get("event_id","")
                        if eid and c.execute("SELECT 1 FROM seen_events WHERE event_id=?",(eid,)).fetchone():
                            return self.send_json(200,{"esito":"OK","duplicate":True})
                        apply_replicate(c,event)
                        if eid: c.execute("INSERT OR IGNORE INTO seen_events VALUES(?,?)",(eid,now()))
                        c.commit(); return self.send_json(200,{"esito":"OK"})
                    if self.path=="/internal/governance":
                        event=obj["event"]; eid=event.get("event_id","")
                        if eid and c.execute("SELECT 1 FROM seen_events WHERE event_id=?",(eid,)).fetchone():
                            return self.send_json(200,{"esito":"OK","duplicate":True})
                        if eid: c.execute("INSERT OR IGNORE INTO seen_events VALUES(?,?)",(eid,now())); c.commit()
                if self.path=="/internal/commit":
                    return self.send_json(200,commit_local(obj["request_id"],obj["canonical_hash"],obj["participants"]))
                if self.path=="/internal/governance":
                    code,resp=apply_governance_event(obj["event"])
                    # Unknown/bad proposal = retryable (gossip/replica may lag):
                    # unmark seen so outbox retry can redeliver.
                    if resp.get("error") in ("unknown_proposal","bad_proposal"):
                        with lock,db() as c:
                            c.execute("DELETE FROM seen_events WHERE event_id=?",(obj["event"].get("event_id",""),)); c.commit()
                        return self.send_json(503,resp)
                    return self.send_json(200 if code<400 else code,resp)
            elif self.path.startswith("/governance/"):
                obj=unseal_obj(json.loads(body))
                if self.path=="/governance/endowment":
                    signer_fp,signer_pk=gov_verify(obj,self.path)
                    if not signer_fp or signer_fp!=obj.get("fingerprint"):
                        return self.send_json(403,{"esito":"KO","error":"bad_signature"})
                    with db() as c:
                        node=c.execute("SELECT * FROM nodes WHERE fingerprint=?",(signer_fp,)).fetchone()
                        end=c.execute("SELECT * FROM endowments WHERE fingerprint=?",(signer_fp,)).fetchone()
                    if not node or node["sign_pk"]!=signer_pk:
                        return self.send_json(403,{"esito":"KO","error":"unknown_node"})
                    if not end or not end["sealed"]:
                        return self.send_json(404,{"esito":"KO","error":"endowment_pending"})
                    return self.send_json(200,signed({"esito":"OK","fingerprint":signer_fp,
                      "coin_start":end["coin_start"],"coin_end":end["coin_end"],
                      "issuer_fp":end["issuer_fp"],"sealed_b64":end["sealed"]},b"OCCPQ_ENDOWMENT_V1"))
                code,resp=governance(self.path,obj); self.send_json(code,resp)
            elif self.path in ("/admin/register","/admin/issue"):
                xff=self.headers.get("X-Forwarded-For","")
                if xff and xff.split(",")[0].strip() not in ("127.0.0.1","::1"):
                    return self.send_json(403,{"esito":"KO","error":"admin_local_only"})
                if not ADMIN_TOKEN or not secrets.compare_digest(self.headers.get("X-Admin-Token",""),ADMIN_TOKEN):
                    return self.send_json(403,{"esito":"KO","error":"admin_token_required"})
                obj=json.loads(body); out=[]
                with lock,db() as c:
                    if self.path=="/admin/register":
                        for item in obj["coins"]:
                            seed=item["seed"].lower()
                            c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,1)",
                                      (int(item["id"]),sha512(seed.encode()),now()))
                            out.append(int(item["id"]))
                            meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),int(item["id"])+1))
                    else:
                        start=int(obj["start_id"]); count=int(obj["count"])
                        if not (1<=count<=10000): raise ValueError("bad_count")
                        for cid in range(start,start+count):
                            seed=secrets.token_hex(32)
                            c.execute("INSERT INTO coins(id,fingerprint,status,updated,version) VALUES(?,?,'valid',?,1)",
                                      (cid,sha512(seed.encode()),now()))
                            out.append({"id":cid,"seed":seed})
                        meta_set(c,"next_coin_id",max(int(meta_get(c,"next_coin_id","1")),start+count))
                    c.commit()
                self.send_json(200,signed({"esito":"OK","coins":out},b"OCCPQ_ISSUE_RECEIPT_V1"))
            else: self.send_json(404,{"esito":"KO","error":"not_found"})
        except Exception:
            self.send_json(400,{"esito":"KO","error":"bad_request"})

if __name__=="__main__":
    init_db()
    if "--init" in sys.argv:
        ID=identity(create=True); ensure_self()
        print(json.dumps({"name":ID["name"],"fingerprint":ID["fingerprint"],
                          "sign_pk":b64(ID["sign_pk"]),"kem_pk":b64(ID["kem_pk"])})); raise SystemExit
    ID=identity(); ensure_self()
    def bootstrap_sync():
        # Background: listening must not wait on bootstrap. Previously
        # 10 tries x (5s timeout + 1s sleep) delayed listen by 60s
        # whenever bootstrap was slow/unreachable.
        for attempt in range(5):
            try:
                with urllib.request.urlopen(BOOTSTRAP_URL.rstrip("/")+"/servers",timeout=2) as r:
                    envelope=json.loads(r.read())
                # Anchored bootstrap: seed known nodes only from a
                # table signed by the pinned anchor or a validator
                # already in our DB (continuity). Unsigned/forged
                # tables seed nothing and are retried, never trusted.
                with db() as c:
                    trusted=anchor_trusted()
                    for r in c.execute("SELECT fingerprint,sign_pk FROM nodes WHERE status IN ('active','known')"):
                        trusted[r["fingerprint"]]=r["sign_pk"]
                    trusted[ID["fingerprint"]]=ID["sign_pk"]
                    current_epoch=int(meta_get(c,"membership_epoch","1"))
                data=verify_servers_obj(envelope,trusted)
                if data is None: raise ValueError("unanchored /servers table rejected")
                if int(data["membership_epoch"])<current_epoch:
                    raise ValueError("stale /servers epoch rejected")
                with lock,db() as c:
                    for n in data.get("servers",[]):
                        if n["fingerprint"]==ID["fingerprint"]: continue
                        pay=ub64(n["payment_kem_pk"]) if n.get("payment_kem_pk") else None
                        c.execute("""INSERT INTO nodes(fingerprint,name,url,sign_pk,kem_pk,status,joined,payment_kem_pk)
                          VALUES(?,?,?,?,?,'known',?,?) ON CONFLICT(fingerprint) DO UPDATE SET
                          name=excluded.name,url=excluded.url,sign_pk=excluded.sign_pk,kem_pk=excluded.kem_pk,
                          payment_kem_pk=COALESCE(excluded.payment_kem_pk,nodes.payment_kem_pk)""",
                          (n["fingerprint"],n["name"],n["url"],ub64(n["sign_pk"]),ub64(n["kem_pk"]),now(),pay))
                    if data.get("membership_epoch"):
                        meta_set(c,"membership_epoch",max(int(meta_get(c,"membership_epoch","1")),data["membership_epoch"]))
                    c.commit()
                return
            except Exception:
                time.sleep(min(30,2**attempt))
    if BOOTSTRAP_URL:
        threading.Thread(target=bootstrap_sync,daemon=True).start()
    threading.Thread(target=outbox_worker,daemon=True).start()
    threading.Thread(target=notification_worker,daemon=True).start()
    def sd_notify(msg):
        path=os.environ.get("NOTIFY_SOCKET","")
        if not path: return
        try:
            addr=("\0"+path[1:]) if path.startswith("@") else path
            with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sk:
                sk.sendto(msg.encode(),addr)
        except Exception: pass
    def watchdog():
        # Prove HTTP health, not merely thread liveness: poll loopback
        # /health, feed systemd WatchdogSec, and (installer opt-in)
        # exit for a clean restart after repeated failures instead of
        # staying wedged at high CPU until an operator notices.
        failures=0; sd_notify("READY=1")
        while True:
            time.sleep(15)
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health",timeout=3) as r:
                    ok=json.loads(r.read()).get("esito")=="OK"
            except Exception: ok=False
            if ok:
                failures=0; sd_notify("WATCHDOG=1")
            else:
                failures+=1
                print(f"WARNING: watchdog health failure {failures}/4",flush=True)
                if failures>=4 and os.environ.get("OCC_WATCHDOG_EXIT","0")=="1":
                    print("ERROR: watchdog exiting for systemd restart",flush=True)
                    os._exit(70)
    threading.Thread(target=watchdog,daemon=True).start()
    if OPERATOR_EMAIL and not _notify_configured():
        print("WARNING: OCC_OPERATOR_EMAIL set but SMTP notification config incomplete; emails will stay queued",flush=True)
    print(f"OffChainCoin PQ node {ID['name']} fp={ID['fingerprint']} listening {HOST}:{PORT}",flush=True)
    class Server(ThreadingHTTPServer):
        daemon_threads=True; request_queue_size=32; allow_reuse_address=True
        _slots=threading.BoundedSemaphore(_env_int("OCC_HTTP_CONCURRENCY",16,4,512))
        def process_request(self,request,client_address):
            # Bounded handler threads: excess connections are refused
            # immediately instead of spawning unbounded threads that
            # contend for GIL/PQ/SQLite and starve /health.
            if not self._slots.acquire(blocking=False):
                try: request.close()
                except Exception: pass
                return
            try:
                super().process_request(request,client_address)
            except Exception:
                self._slots.release(); raise
        def process_request_thread(self,request,client_address):
            try: super().process_request_thread(request,client_address)
            finally: self._slots.release()
    Server((HOST,PORT),H).serve_forever(poll_interval=0.5)
