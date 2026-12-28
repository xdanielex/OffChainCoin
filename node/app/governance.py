#!/usr/bin/env python3
"""OffChainCoin PQ governance CLI for a node operator.

Run it on the node itself. It reads the local node identity only to sign
governance requests; secret keys, admin tokens, coin seeds and the sealed
endowment contents are never printed.

Examples (installed node):
  sudo python3 /opt/offchaincoin-pq/app/governance.py identity
  sudo python3 /opt/offchaincoin-pq/app/governance.py join \
      --payment-key-file ~/payment-key.txt
  sudo python3 /opt/offchaincoin-pq/app/governance.py proposals
  sudo python3 /opt/offchaincoin-pq/app/governance.py vote \
      --proposal-id PROPOSAL_ID --approve
  sudo python3 /opt/offchaincoin-pq/app/governance.py endowment \
      --out ~/offchaincoin-sealed.zip
  sudo python3 /opt/offchaincoin-pq/app/governance.py test-seal \
      --payment-key-file ~/payment-key.txt --count 5 --out-dir ~/test-seals
  sudo python3 /opt/offchaincoin-pq/app/governance.py register-payment-key \
      --payment-key-file ~/payment-key.txt
  sudo python3 /opt/offchaincoin-pq/app/governance.py add-coins \
      --amount 100 --reason "validator operating costs"
  # then EVERY operator, on their own node:
  sudo python3 /opt/offchaincoin-pq/app/governance.py prepare-share \
      --proposal-id PROPOSAL_ID --out ~/add-coins-share.zip
  sudo python3 /opt/offchaincoin-pq/app/governance.py exclude \
      --target NODE_FINGERPRINT --reason "node offline"
  sudo python3 /opt/offchaincoin-pq/app/governance.py replace-lost \
      --incident-id migration-v30-20261223 --exempt-proof ~/recovery-exempt-proof.json \
      --expected-exempt 207 --expected-revoked 2811 --reason "lost wallet migration export"
  sudo python3 /opt/offchaincoin-pq/app/governance.py prepare-replacement \
      --proposal-id PROPOSAL_ID --out ~/recovery-replacement.zip

Defaults come from /opt/offchaincoin-pq/node.env: join/endowment use
OCC_BOOTSTRAP_URL, vote/proposals use this node's OCC_PUBLIC_URL.
Use --to URL to override the validator that receives the request.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import sys
import urllib.error
import uuid
import zipfile
import io
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pqlib import load

HOME = os.environ.get("OCC_HOME", "/opt/offchaincoin-pq")
SIGN_PK_BYTES = 2080
KEM_PK_BYTES = 1088
# Plaintext marker for diagnostic test seals. The Android app recognises
# it after authentication and reports that authentication passed and the
# file contains no coins, instead of a generic invalid-package error.
TEST_SEAL_MARKER = b"OFFCHAINCOIN-PQ-DIAGNOSTIC-TEST-SEAL/1"


def b64(raw):
    return base64.b64encode(raw).decode()


def ub64(text):
    if not isinstance(text, str):
        raise ValueError("expected base64 text")
    text = text.strip()
    # Accept both standard base64 (node payloads) and base64url without
    # padding (the Android app's OCCPQKEY1 payment-key payload).
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text, altchars=b"-_", validate=False)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def node_fingerprint(sign_pk):
    return hashlib.sha512(sign_pk).hexdigest()[:32]


def payment_fingerprint(payment_pk):
    # Same short fingerprint the Android app shows for My Payment Key.
    return hashlib.sha256(payment_pk).hexdigest()[:16]


def read_node_env():
    """Read non-secret routing defaults from node.env without executing it."""
    values = {}
    path = os.environ.get("OCC_NODE_ENV", os.path.join(HOME, "node.env"))
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                if key.strip() in {
                    "OCC_HOME", "OCC_NODE_NAME", "OCC_PUBLIC_URL",
                    "OCC_BOOTSTRAP_URL", "OCC_PQ_LIB",
                    "OCC_ANCHOR_FP", "OCC_ANCHOR_SIGN_PK_B64",
                }:
                    values[key.strip()] = value.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    return values


NODE_ENV = read_node_env()


def env_value(name, default=""):
    return os.environ.get(name) or NODE_ENV.get(name) or default


def load_identity():
    path = os.environ.get(
        "OCC_IDENTITY", os.path.join(HOME, "data", "node-identity.json"))
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        raise SystemExit(
            f"node identity not found at {path}; run this on the installed "
            "node (with sudo if the data directory is private)")
    except PermissionError:
        raise SystemExit(
            f"cannot read node identity at {path}; re-run with sudo")
    try:
        sign_pk = ub64(data["sign_pk"])
        sign_sk = ub64(data["sign_sk"])
        kem_pk = ub64(data["kem_pk"])
    except Exception:
        raise SystemExit("node identity file is malformed")
    if len(sign_pk) != SIGN_PK_BYTES or len(kem_pk) != KEM_PK_BYTES:
        raise SystemExit("node identity public keys have unexpected sizes")
    fingerprint = node_fingerprint(sign_pk)
    if data.get("fingerprint") != fingerprint:
        raise SystemExit("node identity fingerprint does not match sign_pk")
    return {
        "name": data.get("name") or env_value("OCC_NODE_NAME", "node"),
        "fingerprint": fingerprint,
        "sign_pk": sign_pk,
        "sign_sk": sign_sk,
        "kem_pk": kem_pk,
    }


def pq_lib():
    if not os.environ.get("OCC_PQ_LIB"):
        candidate = env_value(
            "OCC_PQ_LIB", os.path.join(HOME, "lib", "liboffchaincoin_pq.so"))
        if candidate:
            os.environ["OCC_PQ_LIB"] = candidate
    return load()


def clean_url(url, what="validator URL"):
    url = (url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(url)
    local_http = parsed.scheme == "http" and parsed.hostname in {
        "127.0.0.1", "localhost", "::1"}
    if not parsed.netloc or (parsed.scheme != "https" and not local_http):
        raise SystemExit(f"{what} must be an https:// URL (got {url!r})")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise SystemExit(f"{what} must have no path, query or fragment")
    return url


def default_target(command, explicit):
    if explicit:
        return clean_url(explicit)
    if command in ("join", "endowment"):
        target = env_value("OCC_BOOTSTRAP_URL")
        if not target:
            raise SystemExit(
                "no bootstrap validator configured; pass "
                "--to https://offchaincoin-node0.duckdns.org")
        return clean_url(target, "bootstrap validator URL")
    target = env_value("OCC_PUBLIC_URL") or "http://127.0.0.1:8790"
    return clean_url(target)


def http_json(method, url, obj=None, timeout=20):
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json",
                 "User-Agent": "OffChainCoin-PQ-governance-cli/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode())
        except Exception:
            raise SystemExit(f"validator returned HTTP {e.code}")
    except Exception as e:
        raise SystemExit(f"cannot reach validator {url}: {e}")


_target_kem_cache = {}


def target_kem_pk(target):
    """Recipient validator loop-KEM public key from its signed
    handshake. Governance payloads are sealed to it (2026-12-25):
    TLS alone must not expose them to harvest-now/decrypt-later."""
    if target not in _target_kem_cache:
        code, hs = http_json("POST", target + "/handshake", {})
        kem_pk = ub64(hs.get("kem_pk", ""))
        if code != 200 or len(kem_pk) != KEM_PK_BYTES:
            raise SystemExit(f"cannot get validator KEM key from {target}")
        _target_kem_cache[target] = kem_pk
    return _target_kem_cache[target]


def signed_post(pq, identity, target, path, obj):
    msg = b"OCCPQ_GOVERNANCE_V1|" + path.encode() + b"|" + canon(obj)
    body = {
        **obj,
        "signer_pk": b64(identity["sign_pk"]),
        "signature": b64(pq.sign(identity["sign_sk"], identity["sign_pk"], msg)),
    }
    sealed = seal_plaintext(pq, target_kem_pk(target), canon(body))
    return http_json("POST", target + path, {"sealed_b64": b64(sealed)})


SECRET_KEYS = {
    "sign_sk", "kem_sk", "admin_token", "seed", "seeds", "sealed",
    "sealed_b64", "signature", "signer_pk",
}
LONG_PUBLIC_KEYS = {"sign_pk", "kem_pk", "payment_kem_pk"}


def sanitized(value):
    """Copy a response for display, dropping secrets and huge public keys."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in SECRET_KEYS:
                continue
            if key in LONG_PUBLIC_KEYS:
                continue
            if key == "payload" and isinstance(item, str):
                try:
                    item = json.loads(item)
                except Exception:
                    pass
            if key == "payload" and isinstance(item, dict):
                payload = sanitized(item)
                if isinstance(payload.get("coins"), list):
                    coins = payload.pop("coins")
                    payload["coin_count"] = len(coins)
                for list_key in ("exempt_ids", "revoked_ids"):
                    if isinstance(payload.get(list_key), list):
                        payload[list_key.replace("_ids", "_count")] = len(payload.pop(list_key))
                if isinstance(payload.get("shares"), list):
                    for share in payload["shares"]:
                        if isinstance(share, dict) and isinstance(
                                share.get("coins"), list):
                            share["coin_count"] = len(share.pop("coins"))
                if item.get("payment_kem_pk"):
                    try:
                        payload["payment_key_fingerprint"] = payment_fingerprint(
                            ub64(item["payment_kem_pk"]))
                    except Exception:
                        pass
                out[key] = payload
            else:
                out[key] = sanitized(item)
        return out
    if isinstance(value, list):
        return [sanitized(item) for item in value]
    return value


def print_response(code, response):
    print(json.dumps(sanitized(response), indent=2, sort_keys=True))
    if code >= 400 or response.get("esito") == "KO":
        raise SystemExit(1)



# Signed, anchored /servers (v41): same pinned genesis anchor as the
# wallet/node. A table is trusted only when signed by the anchor or by
# this operator's own node identity. Other networks override with
# OCC_ANCHOR_FP / OCC_ANCHOR_SIGN_PK_B64.
ANCHOR_FP = env_value("OCC_ANCHOR_FP", "a29372c93c6e8da15f3947a7f748cb57")
ANCHOR_SIGN_PK = env_value("OCC_ANCHOR_SIGN_PK_B64", (
    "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"
    "6arthOyoC4juJfbO8pTtGxT/7Rz2MPhq67MIng=="))

def verify_servers_listing(pq, listing, identity=None):
    """Verify a signed /servers envelope; return its core or exit.
    Unsigned tables are rejected (no downgrade): update the node."""
    trusted = {}
    try:
        anchor_pk = ub64(ANCHOR_SIGN_PK)
        if len(anchor_pk) == SIGN_PK_BYTES and node_fingerprint(anchor_pk) == ANCHOR_FP:
            trusted[ANCHOR_FP] = anchor_pk
    except Exception:
        pass
    if identity is not None:
        trusted[identity["fingerprint"]] = identity["sign_pk"]
    try:
        core_bytes = ub64(listing["core_b64"]); core = json.loads(core_bytes)
        assert canon(core) == core_bytes and core.get("esito") == "OK"
        import time as _time
        issued = int(core["issued_at"]); expires = int(core["expires_at"])
        assert 0 < expires - issued <= 3600
        assert issued <= _time.time() + 300 and expires >= _time.time() - 300
        servers = core["servers"]; assert servers
        assert int(core["quorum_size"]) == (len(servers) if len(servers) <= 3 else len(servers)//2 + 1)
        by_fp = {}
        for s in servers:
            spk = ub64(s["sign_pk"])
            assert len(spk) == SIGN_PK_BYTES and node_fingerprint(spk) == s["fingerprint"]
            assert len(ub64(s["kem_pk"])) == KEM_PK_BYTES
            assert s["fingerprint"] not in by_fp
            by_fp[s["fingerprint"]] = spk
        signer_fp = listing["signer_fp"]
        assert trusted.get(signer_fp) == by_fp.get(signer_fp), "unanchored signer"
        assert listing.get("servers") == servers
        assert pq.verify(by_fp[signer_fp], b"OCCPQ_SERVERS_V1|" + core_bytes,
                         ub64(listing["signature"]))
    except SystemExit:
        raise
    except Exception as e:
        raise SystemExit(
            "validator table (/servers) is not signed/anchored or is "
            f"stale ({e}); refusing to trust it. Update the node to "
            "v41+, or set OCC_ANCHOR_FP/OCC_ANCHOR_SIGN_PK_B64 for "
            "this network's genesis validator.")
    return core

def verify_signed_response(pq, target, response, domain):
    """Verify a node-signed receipt against the validator list, if signed."""
    if not response.get("signature"):
        return
    signer_fp = response.get("signer_fp")
    _, servers = http_json("GET", target + "/servers")
    try:
        _identity = load_identity()
    except SystemExit:
        _identity = None
    verify_servers_listing(pq, servers, _identity)
    sign_pk = None
    for server in servers.get("servers", []):
        if server.get("fingerprint") == signer_fp:
            sign_pk = ub64(server["sign_pk"])
            break
    if sign_pk is None or node_fingerprint(sign_pk) != signer_fp:
        raise SystemExit("signed receipt comes from an unknown validator")
    core = {k: v for k, v in response.items()
            if k not in ("signature", "signer_fp")}
    if not pq.verify(sign_pk, domain + b"|" + canon(core),
                     ub64(response["signature"])):
        raise SystemExit("signed receipt verification failed")


def parse_payment_key(text):
    text = text.strip()
    if not text:
        raise SystemExit("payment key input is empty")
    # App payload: OCCPQKEY1//<16-hex fingerprint>//<base64url public key>
    if text.startswith("OCCPQKEY1//"):
        parts = text.split("//")
        if len(parts) != 3:
            raise SystemExit("malformed OCCPQKEY1 payment key")
        try:
            pk = ub64(parts[2])
        except Exception:
            raise SystemExit("malformed OCCPQKEY1 payment key")
        if len(pk) != KEM_PK_BYTES:
            raise SystemExit("payment public key has unexpected size")
        if payment_fingerprint(pk) != parts[1].lower():
            raise SystemExit("payment key fingerprint does not match public key")
        return pk
    # A JSON object containing payment_kem_pk / payment_key, or raw base64.
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            text = obj.get("payment_kem_pk") or obj.get("payment_key") or ""
        except Exception:
            raise SystemExit("malformed payment key JSON")
        if text.startswith("OCCPQKEY1//"):
            return parse_payment_key(text)
    try:
        pk = ub64(text)
    except Exception:
        raise SystemExit("payment key is not valid base64 / OCCPQKEY1 text")
    if len(pk) != KEM_PK_BYTES:
        raise SystemExit(
            "payment public key has unexpected size; use the public key "
            "from the app's My Payment Key screen, never a backup/private key")
    return pk


def read_payment_key(args):
    if args.payment_key_file:
        try:
            with open(args.payment_key_file, encoding="utf-8") as f:
                return parse_payment_key(f.read())
        except FileNotFoundError:
            raise SystemExit(
                f"payment key file not found: {args.payment_key_file}")
    if args.payment_key:
        return parse_payment_key(args.payment_key)
    raise SystemExit(
        "this command needs the operator payment public key: pass "
        "--payment-key-file payment-key.txt (saved from My Payment Key)")


def _rot(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xffffffff


def _qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = _rot(x[d], 16)
    x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = _rot(x[b], 12)
    x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = _rot(x[d], 8)
    x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = _rot(x[b], 7)


def chacha20_counter1(key, nonce, data):
    """ChaCha20 initial counter 1, exactly as Android Crypto.chacha20
    and node.chacha20 after the counter fix. Kept local so this CLI
    does not import node.py (which loads validator state)."""
    const = b"expand 32-byte k"
    out = bytearray()
    for block in range((len(data) + 63) // 64):
        ctr = block + 1
        st = list(struct.unpack("<4I", const) +
                  struct.unpack("<8I", key) + (ctr,) +
                  struct.unpack("<3I", nonce))
        w = st[:]
        for _ in range(10):
            _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13)
            _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
            _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12)
            _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
        ks = struct.pack("<16I", *[((w[i] + st[i]) & 0xffffffff)
                                   for i in range(16)])
        chunk = data[block * 64:(block + 1) * 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def seal_plaintext(pq, payment_pk, plaintext):
    """OCCPQKEM1 wire format: fingerprint + loop-KEM ciphertext +
    nonce + ChaCha20(counter 1) cipher + HMAC tag."""
    fp = payment_fingerprint(payment_pk)
    ct, ss = pq.kem_encap(payment_pk)
    try:
        def derive(label):
            return hmac.new(
                ss, f"OFFCHAINCOIN-PQ-DEMO-V1|{label}".encode(),
                hashlib.sha256).digest()
        nonce = secrets.token_bytes(12)
        cipher = chacha20_counter1(derive("enc"), nonce, plaintext)
        tag = hmac.new(derive("mac"), nonce + cipher,
                       hashlib.sha256).digest()
    finally:
        # ss is immutable bytes from ctypes; drop the reference promptly.
        ss = None
    return b"OCCPQKEM1" + fp.encode() + ct + nonce + cipher + tag


def seal_test_file(pq, payment_pk, index, count):
    fp = payment_fingerprint(payment_pk)
    plaintext = (
        TEST_SEAL_MARKER + b"\n" +
        f"file {index} of {count}\n".encode() +
        f"payment_key_fingerprint {fp}\n".encode() +
        b"diagnostic only: no coins in this file\n")
    return seal_plaintext(pq, payment_pk, plaintext)


def write_private(path, data):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def clean_reason(reason):
    reason = " ".join((reason or "").split())
    if not reason or len(reason) > 200:
        raise SystemExit("--reason is required (1-200 characters)")
    if any(ord(ch) < 32 for ch in reason):
        raise SystemExit("--reason contains control characters")
    return reason


def cmd_identity(args):
    identity = load_identity()
    print(json.dumps({
        "name": identity["name"],
        "fingerprint": identity["fingerprint"],
        "public_url": env_value("OCC_PUBLIC_URL"),
        "bootstrap_url": env_value("OCC_BOOTSTRAP_URL"),
    }, indent=2, sort_keys=True))


def cmd_join(args):
    identity = load_identity()
    pq = pq_lib()
    target = default_target("join", args.to)
    public_url = clean_url(
        args.url or env_value("OCC_PUBLIC_URL"), "this node's public URL")
    payment_pk = read_payment_key(args)
    payload = {
        "name": args.name or identity["name"],
        "url": public_url,
        "fingerprint": identity["fingerprint"],
        "sign_pk": b64(identity["sign_pk"]),
        "kem_pk": b64(identity["kem_pk"]),
        "payment_kem_pk": b64(payment_pk),
    }
    obj = {"type": "join", "payload": payload}
    if args.nonce:
        obj["nonce"] = args.nonce
    code, response = signed_post(
        pq, identity, target, "/governance/propose", obj)
    response = {
        **response,
        "candidate": identity["fingerprint"],
        "candidate_name": payload["name"],
        "candidate_url": public_url,
        "payment_key_fingerprint": payment_fingerprint(payment_pk),
        "submitted_to": target,
    }
    print_response(code, response)


def cmd_proposals(args):
    target = default_target("proposals", args.to)
    code, response = http_json("GET", target + "/governance/proposals")
    print_response(code, response)


def cmd_vote(args):
    identity = load_identity()
    pq = pq_lib()
    target = default_target("vote", args.to)
    if not re.fullmatch(r"[0-9a-fA-F]{32}", args.proposal_id):
        raise SystemExit("proposal id must be 32 hexadecimal characters")
    obj = {"proposal_id": args.proposal_id.lower(), "approve": bool(args.approve)}
    code, response = signed_post(
        pq, identity, target, "/governance/vote", obj)
    if code < 400 and response.get("esito") == "OK":
        verify_signed_response(
            pq, target, response, b"OCCPQ_GOVERNANCE_RECEIPT_V1")
    response = {**response, "voter": identity["fingerprint"],
                "submitted_to": target}
    print_response(code, response)


def cmd_endowment(args):
    identity = load_identity()
    pq = pq_lib()
    target = default_target("endowment", args.to)
    out = os.path.expanduser(args.out)
    if os.path.exists(out) and not args.force:
        raise SystemExit(
            f"{out} already exists; choose another --out or pass --force")
    code, response = signed_post(
        pq, identity, target, "/governance/endowment",
        {"fingerprint": identity["fingerprint"]})
    if code >= 400 or response.get("esito") != "OK":
        print_response(code, response)
    verify_signed_response(pq, target, response, b"OCCPQ_ENDOWMENT_V1")
    try:
        sealed = ub64(response["sealed_b64"])
    except Exception:
        raise SystemExit("validator returned a malformed sealed endowment")
    if not sealed.startswith(b"OCCPQKEM1"):
        raise SystemExit(
            "sealed endowment is not in app-importable OCCPQKEM1 format; "
            "update the issuing node before retrieving it")
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, exist_ok=True)
    tmp = out + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(sealed)
        os.chmod(tmp, 0o600)
        os.replace(tmp, out)
        os.chmod(out, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    print(json.dumps({
        "esito": "OK",
        "fingerprint": response.get("fingerprint"),
        "coin_start": response.get("coin_start"),
        "coin_end": response.get("coin_end"),
        "coins": (response.get("coin_end", 0) - response.get("coin_start", 1) + 1),
        "issuer_fp": response.get("issuer_fp"),
        "sealed_file": out,
        "sealed_bytes": len(sealed),
        "next": "copy this file privately to the phone and use Import Coin; "
                "it opens only with the payment key from the join proposal",
    }, indent=2, sort_keys=True))


def cmd_register_payment_key(args):
    identity = load_identity()
    pq = pq_lib()
    target = default_target("register-payment-key", args.to)
    payment_pk = read_payment_key(args)
    code, response = signed_post(
        pq, identity, target, "/governance/register-payment-key",
        {"payload": {"payment_kem_pk": b64(payment_pk)},
         "nonce": secrets.token_hex(16)})
    if code >= 400 or response.get("esito") != "OK":
        print_response(code, response)
    print(json.dumps({
        "esito": "OK",
        "node": identity["name"],
        "node_fp": identity["fingerprint"],
        "payment_key_fingerprint": payment_fingerprint(payment_pk),
        "submitted_to": target,
        "next": "registration gossips to active nodes; repeat on "
                "every node whose operator key is not registered",
    }, indent=2, sort_keys=True))


def seal_coin_batch(pq, identity, payment_pk, ids, seeds):
    coins_text = ("\n".join(
        f"{cid}//{seed}" for cid, seed in zip(ids, seeds)) + "\n").encode()
    transfer_id = str(uuid.uuid4())
    msg = (b"OFFCHAINCOIN-PQ-COIN-BATCH/1|" + transfer_id.encode() +
           b"|" + coins_text)
    signature = pq.sign(identity["sign_sk"], identity["sign_pk"], msg)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("coins.txt", coins_text)
        z.writestr("signature.bin", signature)
        z.writestr("pubkey.bin", identity["sign_pk"])
        z.writestr("transfer-id.txt", transfer_id)
    return seal_plaintext(pq, payment_pk, buf.getvalue())


def cmd_add_coins(args):
    """Create an issuance draft only. The proposer generates NO seeds
    and submits NO coin fingerprints: each operator later runs
    prepare-share on their own node. Equal floor shares among ALL
    active nodes; indivisible remainder is NOT issued."""
    if not 1 <= args.amount <= 10000:
        raise SystemExit("--amount must be between 1 and 10000")
    if args.start_id is not None and args.start_id <= 0:
        raise SystemExit("--start-id must be positive")
    reason = clean_reason(args.reason)
    identity = load_identity(); pq = pq_lib()
    target = default_target("add-coins", args.to)
    code, listing = http_json("GET", target + "/servers")
    if code >= 400 or listing.get("esito") != "OK": print_response(code, listing)
    verify_servers_listing(pq, listing, identity)
    servers = sorted(listing.get("servers", []), key=lambda x: x.get("fingerprint", ""))
    if not servers: raise SystemExit("no active nodes in validator list")
    per_share = args.amount // len(servers); issued = per_share * len(servers)
    remainder = args.amount - issued
    if per_share <= 0:
        raise SystemExit(f"requested {args.amount} among {len(servers)} active nodes issues 0 "
                         f"(remainder is not issued); request at least {len(servers)}")
    for server in servers:
        if not server.get("payment_kem_pk"):
            raise SystemExit(f"active node {server.get('name')} ({str(server.get('fingerprint',''))[:8]}) "
                             "has no registered operator payment key; run register-payment-key on that node first")
        payment_pk = ub64(server["payment_kem_pk"])
        if len(payment_pk) != KEM_PK_BYTES or server.get("payment_key_fingerprint") != payment_fingerprint(payment_pk):
            raise SystemExit("registered payment key fingerprint mismatch")
    code, nxt = signed_post(pq, identity, target, "/governance/next-coin-id", {})
    if code >= 400 or nxt.get("esito") != "OK": print_response(code, nxt)
    next_id = int(nxt["next_coin_id"]); start = args.start_id if args.start_id is not None else next_id
    if start < next_id:
        raise SystemExit(f"--start-id {start} is below next available coin id {next_id}; omit --start-id")
    shares=[]; cursor=start
    for server in servers:
        shares.append({"node_fp":server["fingerprint"],"name":server.get("name"),
          "amount":per_share,"coin_start":cursor,"coin_end":cursor+per_share-1,
          "payment_key_fingerprint":server["payment_key_fingerprint"]})
        cursor += per_share
    payload={"distribution_version":3,"requested_amount":args.amount,"issued_amount":issued,
      "unissued_remainder":remainder,"active_snapshot":[x["fingerprint"] for x in servers],
      "shares":shares,"coin_start":start,"coin_end":start+issued-1,"reason":reason}
    obj={"type":"add_coins","payload":payload,"nonce":secrets.token_hex(16)}
    code,response=signed_post(pq,identity,target,"/governance/propose",obj)
    if code>=400 or response.get("esito")!="OK": print_response(code,response)
    print(json.dumps({"esito":"OK","proposal_id":response.get("proposal_id"),"status":response.get("status"),
      "type":"add_coins","requested_amount":args.amount,"issued_amount":issued,
      "unissued_remainder":remainder,"per_node_share":per_share,"active_nodes":len(servers),
      "coin_start":start,"coin_end":start+issued-1,"shares":shares,"reason":reason,
      "votes_needed":response.get("votes_needed"),"voter_snapshot":response.get("voter_snapshot"),
      "prepared_shares":response.get("prepared_shares",[]),"missing_shares":response.get("missing_shares",[]),
      "expires_at":response.get("expires_at"),"submitted_to":target,
      "next":"every operator runs prepare-share on their OWN node; voting opens only when all shares are prepared. "
             "The proposer knows no other operator's seeds."},indent=2,sort_keys=True))

def cmd_prepare_share(args):
    """Generate ONLY this node's share locally, seal it to this
    operator's registered payment key, submit signed fingerprints."""
    if not re.fullmatch(r"[0-9a-fA-F]{32}",args.proposal_id):
        raise SystemExit("proposal id must be 32 hexadecimal characters")
    pid=args.proposal_id.lower(); identity=load_identity(); pq=pq_lib()
    target=default_target("prepare-share",args.to)
    out=os.path.expanduser(args.out)
    if os.path.exists(out) and not args.force:
        raise SystemExit(f"{out} already exists; choose another --out or pass --force")
    code,listing=http_json("GET",target+"/governance/proposals")
    if code>=400 or listing.get("esito")!="OK": print_response(code,listing)
    prop=next((x for x in listing.get("proposals",[]) if x.get("id")==pid),None)
    if not prop: raise SystemExit("unknown proposal on this validator; wait for gossip or check --to")
    if prop.get("type")!="add_coins": raise SystemExit("proposal is not add_coins")
    if identity["fingerprint"] in prop.get("prepared_shares",[]):
        raise SystemExit("this node's share is already prepared and cannot be substituted; use the sealed file created then")
    if prop.get("status")!="preparing":
        raise SystemExit(f"proposal status is {prop.get('status')}, not preparing")
    payload=prop.get("payload")
    if isinstance(payload,str): payload=json.loads(payload)
    alloc=next((x for x in payload.get("shares",[]) if x.get("node_fp")==identity["fingerprint"]),None)
    if not alloc: raise SystemExit("this node has no share allocation in the draft snapshot")
    code,servers=http_json("GET",target+"/servers")
    if code>=400 or servers.get("esito")!="OK": print_response(code,servers)
    verify_servers_listing(pq,servers,identity)
    verify_servers_listing(pq,servers,identity)
    verify_servers_listing(pq,servers,identity)
    own=next((x for x in servers.get("servers",[]) if x.get("fingerprint")==identity["fingerprint"]),None)
    if not own or not own.get("payment_kem_pk"):
        raise SystemExit("this node has no registered operator payment key; run register-payment-key first")
    payment_pk=ub64(own["payment_kem_pk"])
    if payment_fingerprint(payment_pk)!=alloc.get("payment_key_fingerprint"):
        raise SystemExit("registered payment key changed since draft; share is bound to the draft payment fingerprint")
    if args.payment_key_file or args.payment_key:
        if read_payment_key(args)!=payment_pk:
            raise SystemExit("supplied payment key does not match this node's registered payment key")
    ids=list(range(int(alloc["coin_start"]),int(alloc["coin_end"])+1))
    seeds=[secrets.token_hex(32) for _ in ids]
    sealed=seal_coin_batch(pq,identity,payment_pk,ids,seeds)
    write_private(out,sealed)
    share={"proposal_id":pid,"node_fp":identity["fingerprint"],"amount":int(alloc["amount"]),
      "coin_start":ids[0],"coin_end":ids[-1],"payment_key_fingerprint":alloc["payment_key_fingerprint"],
      "coins":[{"id":cid,"fingerprint":hashlib.sha512(seed.encode()).hexdigest()} for cid,seed in zip(ids,seeds)]}
    code,response=signed_post(pq,identity,target,"/governance/prepare-share",{"payload":share})
    if code>=400 or response.get("esito")!="OK":
        try: os.unlink(out)
        except OSError: pass
        print_response(code,response)
    print(json.dumps({"esito":"OK","proposal_id":pid,"node":identity["name"],"node_fp":identity["fingerprint"],
      "status":response.get("status"),"amount":len(ids),"coin_start":ids[0],"coin_end":ids[-1],
      "payment_key_fingerprint":alloc["payment_key_fingerprint"],"sealed_file":out,"sealed_bytes":len(sealed),
      "prepared_shares":response.get("prepared_shares",[]),"missing_shares":response.get("missing_shares",[]),
      "submitted_to":target,
      "warning":"seeds were generated only on this node and sealed to your payment key; do not import until proposal status is executed"},indent=2,sort_keys=True))

def cmd_replace_lost(args):
    """Draft revoke/replace recovery. Exempt proof lists id+fingerprint
    for coins proved held on surviving phone/wallet (no seeds). Server
    snapshot partitions valid registry: exempt kept, complement revoked,
    equal replacement prepared later only by recipient operator node."""
    reason=clean_reason(args.reason)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{7,80}",args.incident_id):
        raise SystemExit("--incident-id must be 8-81 chars [A-Za-z0-9._-]")
    try:
        with open(os.path.expanduser(args.exempt_proof),encoding="utf-8") as f: proof=json.load(f)
    except Exception as e: raise SystemExit(f"cannot read exempt proof: {e}")
    if proof.get("type")!="offchaincoin-recovery-exempt-proof" or proof.get("version")!=1:
        raise SystemExit("exempt proof type/version not recognized")
    proof_coins=proof.get("coins")
    if not isinstance(proof_coins,list) or int(proof.get("count",-1))!=len(proof_coins):
        raise SystemExit("exempt proof count mismatch")
    exempt=[]; proof_fp={}
    for item in proof_coins:
        try: cid=int(item["id"]); fin=str(item["fingerprint"]).lower()
        except Exception: raise SystemExit("exempt proof coin malformed")
        if cid<=0 or cid in proof_fp or not re.fullmatch(r"[0-9a-f]{128}",fin):
            raise SystemExit("exempt proof coin malformed/duplicate")
        exempt.append(cid); proof_fp[cid]=fin
    exempt.sort()
    if args.expected_exempt is not None and len(exempt)!=args.expected_exempt:
        raise SystemExit(f"exempt count {len(exempt)} != expected {args.expected_exempt}; STOP, do not propose")
    identity=load_identity(); pq=pq_lib(); target=default_target("replace-lost",args.to)
    code,servers=http_json("GET",target+"/servers")
    if code>=400 or servers.get("esito")!="OK": print_response(code,servers)
    own=next((x for x in servers.get("servers",[]) if x.get("fingerprint")==identity["fingerprint"]),None)
    if not own or not own.get("payment_kem_pk"):
        raise SystemExit("this node has no registered recipient payment key; run register-payment-key first")
    recipient_fp=own["payment_key_fingerprint"]
    if args.expected_recipient_fingerprint and recipient_fp!=args.expected_recipient_fingerprint.lower():
        raise SystemExit(f"recipient payment fingerprint {recipient_fp} != expected {args.expected_recipient_fingerprint}; STOP")
    code,snap=signed_post(pq,identity,target,"/governance/coin-snapshot",{})
    if code>=400 or snap.get("esito")!="OK": print_response(code,snap)
    valid={int(x["id"]):x for x in snap.get("coins",[])}
    if len(valid)!=int(snap.get("valid_count",-1)): raise SystemExit("coin snapshot count mismatch")
    for cid in exempt:
        if cid not in valid: raise SystemExit(f"exempt coin {cid} not valid in registry; STOP")
        if valid[cid]["fingerprint"]!=proof_fp[cid]:
            raise SystemExit(f"exempt coin {cid} fingerprint mismatch (spent/rotated since proof?); regenerate proof, STOP")
    revoked=sorted(set(valid)-set(exempt))
    if args.expected_revoked is not None and len(revoked)!=args.expected_revoked:
        raise SystemExit(f"revoked complement {len(revoked)} != expected {args.expected_revoked}; STOP, do not propose")
    if not revoked: raise SystemExit("no revoked complement")
    start=int(snap["next_coin_id"])
    for r in snap.get("reserved_ranges",[]):
        start=max(start,int(r["coin_end"])+1)
    payload={"recovery_version":1,"incident_id":args.incident_id,"reason":reason,
      "active_snapshot":snap["active_snapshot"],"valid_count":len(valid),
      "valid_snapshot_hash":snap["valid_snapshot_hash"],"exempt_ids":exempt,
      "revoked_ids":revoked,"exempt_count":len(exempt),"revoked_count":len(revoked),
      "replacement_amount":len(revoked),"coin_start":start,"coin_end":start+len(revoked)-1,
      "recipient_payment_fingerprint":recipient_fp,"preparer_node_fp":identity["fingerprint"]}
    obj={"type":"replace_lost","payload":payload,"nonce":secrets.token_hex(16)}
    code,response=signed_post(pq,identity,target,"/governance/propose",obj)
    if code>=400 or response.get("esito")!="OK": print_response(code,response)
    print(json.dumps({"esito":"OK","proposal_id":response.get("proposal_id"),"status":response.get("status"),
      "type":"replace_lost","incident_id":args.incident_id,"valid_count":len(valid),
      "valid_snapshot_hash":snap["valid_snapshot_hash"],"exempt_count":len(exempt),
      "revoked_count":len(revoked),"replacement_amount":len(revoked),
      "replacement_coin_start":start,"replacement_coin_end":start+len(revoked)-1,
      "recipient_payment_fingerprint":recipient_fp,"preparer_node_fp":identity["fingerprint"],
      "votes_needed":response.get("votes_needed"),"voter_snapshot":response.get("voter_snapshot"),
      "expires_at":response.get("expires_at"),"submitted_to":target,
      "supply_unchanged":"revoked count equals replacement count",
      "next":"run prepare-replacement on THIS recipient operator node, then two-thirds vote; snapshot coins are recovery-locked until executed/expired"},indent=2,sort_keys=True))

def cmd_prepare_replacement(args):
    """Generate replacement seeds only on recipient operator node, seal
    to registered recipient payment key, submit fingerprints only."""
    if not re.fullmatch(r"[0-9a-fA-F]{32}",args.proposal_id):
        raise SystemExit("proposal id must be 32 hexadecimal characters")
    pid=args.proposal_id.lower(); identity=load_identity(); pq=pq_lib()
    target=default_target("prepare-replacement",args.to); out=os.path.expanduser(args.out)
    if os.path.exists(out) and not args.force:
        raise SystemExit(f"{out} already exists; choose another --out or pass --force")
    code,listing=http_json("GET",target+"/governance/proposals")
    if code>=400 or listing.get("esito")!="OK": print_response(code,listing)
    prop=next((x for x in listing.get("proposals",[]) if x.get("id")==pid),None)
    if not prop: raise SystemExit("unknown proposal on this validator; wait for gossip or check --to")
    if prop.get("type")!="replace_lost": raise SystemExit("proposal is not replace_lost")
    if identity["fingerprint"] in prop.get("prepared_shares",[]):
        raise SystemExit("replacement already prepared and cannot be substituted; use sealed file created then")
    if prop.get("status")!="preparing": raise SystemExit(f"proposal status is {prop.get('status')}, not preparing")
    payload=prop.get("payload")
    if isinstance(payload,str): payload=json.loads(payload)
    if payload.get("preparer_node_fp")!=identity["fingerprint"]:
        raise SystemExit("replacement must be prepared on recipient operator node named in proposal")
    code,servers=http_json("GET",target+"/servers")
    if code>=400 or servers.get("esito")!="OK": print_response(code,servers)
    own=next((x for x in servers.get("servers",[]) if x.get("fingerprint")==identity["fingerprint"]),None)
    if not own or not own.get("payment_kem_pk"): raise SystemExit("recipient payment key not registered")
    payment_pk=ub64(own["payment_kem_pk"])
    if payment_fingerprint(payment_pk)!=payload.get("recipient_payment_fingerprint"):
        raise SystemExit("registered payment key changed since draft")
    ids=list(range(int(payload["coin_start"]),int(payload["coin_end"])+1))
    seeds=[secrets.token_hex(32) for _ in ids]
    sealed=seal_coin_batch(pq,identity,payment_pk,ids,seeds)
    if not sealed.startswith(b"OCCPQKEM1") or len(sealed)<3000: raise SystemExit("sealed replacement malformed")
    write_private(out,sealed)
    if os.path.getsize(out)!=len(sealed): raise SystemExit("sealed replacement file size mismatch")
    share={"proposal_id":pid,"node_fp":identity["fingerprint"],"amount":len(ids),
      "coin_start":ids[0],"coin_end":ids[-1],"payment_key_fingerprint":payload["recipient_payment_fingerprint"],
      "coins":[{"id":cid,"fingerprint":hashlib.sha512(seed.encode()).hexdigest()} for cid,seed in zip(ids,seeds)]}
    code,response=signed_post(pq,identity,target,"/governance/prepare-replacement",{"payload":share})
    if code>=400 or response.get("esito")!="OK":
        try: os.unlink(out)
        except OSError: pass
        print_response(code,response)
    print(json.dumps({"esito":"OK","proposal_id":pid,"incident_id":payload.get("incident_id"),
      "node":identity["name"],"node_fp":identity["fingerprint"],"status":response.get("status"),
      "amount":len(ids),"coin_start":ids[0],"coin_end":ids[-1],
      "revoked_count":payload.get("revoked_count"),"exempt_count":payload.get("exempt_count"),
      "recipient_payment_fingerprint":payload["recipient_payment_fingerprint"],
      "sealed_file":out,"sealed_bytes":len(sealed),"submitted_to":target,
      "warning":"do not import until proposal executed; copy sealed file privately to phone, verify nonzero size"},indent=2,sort_keys=True))


def cmd_exclude(args):
    reason = clean_reason(args.reason)
    target_fp = (args.target or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{32}", target_fp):
        raise SystemExit("--target must be a 32-hex node fingerprint")
    identity = load_identity()
    if target_fp == identity["fingerprint"] and not args.allow_self:
        raise SystemExit(
            "refusing to propose exclusion of this node itself; "
            "pass --allow-self only if that is really intended")
    pq = pq_lib()
    target = default_target("exclude", args.to)
    obj = {
        "type": "exclude",
        "payload": {"fingerprint": target_fp, "reason": reason},
        "nonce": secrets.token_hex(16),
    }
    code, response = signed_post(
        pq, identity, target, "/governance/propose", obj)
    if code >= 400 or response.get("esito") != "OK":
        print_response(code, response)
    print(json.dumps({
        "esito": "OK",
        "proposal_id": response.get("proposal_id"),
        "type": "exclude",
        "target": target_fp,
        "reason": reason,
        "votes_needed": response.get("votes_needed"),
        "voter_snapshot": response.get("voter_snapshot"),
        "expires_at": response.get("expires_at"),
        "submitted_to": target,
    }, indent=2, sort_keys=True))


def cmd_test_seal(args):
    """Diagnostic: seal N marker files to a payment public key.

    Distinguishes a systematic server-encap -> Android-decap failure
    (every test file fails authentication in the app) from one bad
    endowment ciphertext (test files authenticate, endowment does
    not). No node identity, network, coins or secrets involved; only
    the public payment key is read.
    """
    if not 1 <= args.count <= 20:
        raise SystemExit("--count must be between 1 and 20")
    pq = pq_lib()
    payment_pk = read_payment_key(args)
    out_dir = os.path.expanduser(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    paths = [os.path.join(out_dir, f"test-seal-{i}.zip")
             for i in range(1, args.count + 1)]
    existing = [p for p in paths if os.path.exists(p)]
    if existing and not args.force:
        raise SystemExit(
            f"{existing[0]} already exists; choose another --out-dir "
            "or pass --force")
    files = []
    for i, path in enumerate(paths, 1):
        sealed = seal_test_file(pq, payment_pk, i, args.count)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(sealed)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        files.append({
            "name": os.path.basename(path),
            "path": path,
            "bytes": len(sealed),
            "sha256": hashlib.sha256(sealed).hexdigest(),
        })
    print(json.dumps({
        "esito": "OK",
        "diagnostic": "test-seal",
        "payment_key_fingerprint": payment_fingerprint(payment_pk),
        "count": args.count,
        "files": files,
        "next": "copy each file to the phone and use Import Coin; "
                "authentication passing shows 'diagnostic test seal "
                "OK: authentication passed, no coins in this file', "
                "while 'sealed file authentication failed' means "
                "server encapsulation did not decapsulate on the phone",
    }, indent=2, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="OffChainCoin PQ node governance "
                    "(join / vote / endowment / register-payment-key / add-coins / prepare-share / exclude / "
                    "test-seal)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("identity", help="show this node's public identity")

    p = sub.add_parser("join", help="propose this node for acceptance")
    p.add_argument("--to", help="bootstrap validator URL")
    p.add_argument("--url", help="this node's public https URL")
    p.add_argument("--name", help="this node's public name")
    p.add_argument("--payment-key-file",
                   help="file saved/shared from the app's My Payment Key")
    p.add_argument("--payment-key",
                   help="OCCPQKEY1 public-key text (file is preferred)")
    p.add_argument("--nonce",
                   help="fresh nonce for a rejoin proposal after exclusion")

    p = sub.add_parser("proposals", help="list governance proposals")
    p.add_argument("--to", help="validator URL")

    p = sub.add_parser("vote", help="vote with this node's identity")
    p.add_argument("--to", help="validator URL receiving the vote")
    p.add_argument("--proposal-id", required=True)
    vote = p.add_mutually_exclusive_group(required=True)
    vote.add_argument("--approve", action="store_true")
    vote.add_argument("--reject", dest="approve", action="store_false")

    p = sub.add_parser(
        "endowment", help="retrieve the sealed 1,000-coin endowment")
    p.add_argument("--to", help="bootstrap/issuer validator URL")
    p.add_argument("--out", default="~/offchaincoin-sealed.zip",
                   help="sealed file to write for app Import Coin")
    p.add_argument("--force", action="store_true", help="overwrite --out")

    p = sub.add_parser(
        "register-payment-key",
        help="register this operator's payment public key in the "
             "node registry (signed by node identity, gossiped)")
    p.add_argument("--to", help="validator URL receiving registration")
    p.add_argument("--payment-key-file",
                   help="public key file from My Payment Key")
    p.add_argument("--payment-key",
                   help="OCCPQKEY1 public-key text (file is preferred)")

    p = sub.add_parser(
        "add-coins",
        help="propose distributed issuance (two-thirds vote): equal "
             "floor shares to all active nodes, remainder unissued")
    p.add_argument("--to", help="validator URL receiving the proposal")
    p.add_argument("--amount", type=int, required=True,
                   help="requested total (1-10000); issued is "
                        "floor(amount/active_nodes)*active_nodes")
    p.add_argument("--start-id", type=int,
                   help="first coin id (default: next available id "
                        "from the validator; never below it)")
    p.add_argument("--reason", required=True,
                   help="public reason recorded in the proposal")
    # No share files here: proposer must never generate other seeds.

    p = sub.add_parser(
        "prepare-share",
        help="generate THIS node's issuance share locally, seal it to "
             "your registered payment key, submit signed fingerprints")
    p.add_argument("--to", help="validator URL receiving the share")
    p.add_argument("--proposal-id", required=True)
    p.add_argument("--out", default="~/add-coins-share.zip",
                   help="sealed share file for app Import Coin after execution")
    p.add_argument("--payment-key-file",
                   help="optional check: must match registered payment key")
    p.add_argument("--payment-key", help="optional OCCPQKEY1 check")
    p.add_argument("--force", action="store_true", help="overwrite --out")

    p = sub.add_parser(
        "replace-lost",
        help="draft revoke/replace recovery (two-thirds): exempt proof kept, complement revoked, equal replacement")
    p.add_argument("--to", help="validator URL receiving proposal")
    p.add_argument("--incident-id", required=True, help="unique recovery incident id, never reusable")
    p.add_argument("--exempt-proof", required=True, help="app recovery exempt proof JSON (id+fingerprint, no seeds)")
    p.add_argument("--expected-exempt", type=int, help="STOP unless exempt count equals this")
    p.add_argument("--expected-revoked", type=int, help="STOP unless revoked complement equals this")
    p.add_argument("--expected-recipient-fingerprint", help="STOP unless registered recipient payment fingerprint equals this")
    p.add_argument("--reason", required=True)

    p = sub.add_parser(
        "prepare-replacement",
        help="generate replacement locally on recipient operator node, seal to recipient payment key")
    p.add_argument("--to", help="validator URL")
    p.add_argument("--proposal-id", required=True)
    p.add_argument("--out", default="~/recovery-replacement.zip")
    p.add_argument("--force", action="store_true")

    p = sub.add_parser(
        "exclude", help="propose excluding an active node (majority "
                        "of the other nodes; target cannot self-vote)")
    p.add_argument("--to", help="validator URL receiving the proposal")
    p.add_argument("--target", required=True,
                   help="32-hex fingerprint of the node to exclude")
    p.add_argument("--reason", required=True,
                   help="public reason recorded in the proposal")
    p.add_argument("--allow-self", action="store_true",
                   help="allow proposing exclusion of this node itself")

    p = sub.add_parser(
        "test-seal",
        help="diagnostic: seal marker files (no coins) to a payment "
             "public key, to test server-encap -> app-decap")
    p.add_argument("--payment-key-file",
                   help="file saved/shared from the app's My Payment Key")
    p.add_argument("--payment-key",
                   help="OCCPQKEY1 public-key text (file is preferred)")
    p.add_argument("--count", type=int, default=5,
                   help="number of test files (1-20, default 5)")
    p.add_argument("--out-dir", default="~/test-seals",
                   help="directory for test-seal-N.zip files")
    p.add_argument("--force", action="store_true",
                   help="overwrite existing test-seal files")

    args = parser.parse_args(argv)
    {
        "identity": cmd_identity,
        "join": cmd_join,
        "proposals": cmd_proposals,
        "vote": cmd_vote,
        "endowment": cmd_endowment,
        "register-payment-key": cmd_register_payment_key,
        "add-coins": cmd_add_coins,
        "prepare-share": cmd_prepare_share,
        "replace-lost": cmd_replace_lost,
        "prepare-replacement": cmd_prepare_replacement,
        "exclude": cmd_exclude,
        "test-seal": cmd_test_seal,
    }[args.command](args)


if __name__ == "__main__":
    main()
