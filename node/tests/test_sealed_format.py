#!/usr/bin/env python3
"""Cross-format sealed-endowment test (server Python <-> Android app).

The Android app seals/opens with ChaCha20 initial counter 1
(Crypto.chacha20). The first governance server build used counter 0:
its endowments authenticate (HMAC is counter-independent) but decrypt
to garbage in the app. This test pins the wire format with an
INDEPENDENT counter-1 implementation written here from RFC 8439 --
never node.chacha20 -- so server/app divergence fails loudly:

1. node.seal_endowment output opens with app-format (counter 1) logic
   and yields the issuer-signed ZIP package.
2. An app-format seal (counter 1) opens with node.chacha20.
3. A legacy counter-0 seal still MAC-verifies, is garbage at
   counter 1, and is the ZIP at counter 0 (the app's legacy fallback).
4. Governance `test-seal` diagnostic files (marker plaintext, no
   coins) open with app-format logic and the matching secret key,
   and fail MAC authentication with a wrong secret key.
"""
import base64, hashlib, hmac, io, os, secrets, struct, subprocess, sys, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SB = "/tmp/occ-sealed-format-test"
subprocess.run(["rm", "-rf", SB], check=True)
os.makedirs(SB)
subprocess.run(
    ["g++", "-O2", "-fPIC", "-shared", "-std=c++17", "-DOC_PQ_NO_MAIN",
     f"-I{ROOT}/native/include", f"-I{ROOT}/native/src",
     f"{ROOT}/native/src/offchaincoin_pq.cpp",
     *[f"{ROOT}/native/src/sign/{m}.cpp" for m in
       ("challenge", "hash", "matrix", "poly", "sampling",
        "serialization", "sign", "util", "platform_linux")],
     f"{ROOT}/native/src/kem/loop_kem.cpp",
     "-o", f"{SB}/liboffchaincoin_pq.so", "-lcrypto"], check=True)
os.environ["OCC_PQ_LIB"] = f"{SB}/liboffchaincoin_pq.so"
os.environ["OCC_HOME"] = SB
sys.path.insert(0, os.path.join(ROOT, "app"))
import governance
import node
from pqlib import PQ
pq = PQ(os.environ["OCC_PQ_LIB"])
node.pq = pq
spk, ssk = pq.sign_keygen()
node.ID = {"sign_pk": spk, "sign_sk": ssk}


def app_chacha20(key, nonce, data, initial_counter=1):
    """Independent RFC 8439 ChaCha20, as Android Crypto.chacha20."""
    def rot(v, n): return ((v << n) | (v >> (32 - n))) & 0xffffffff
    def qr(x, a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = rot(x[d], 16)
        x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = rot(x[b], 12)
        x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = rot(x[d], 8)
        x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = rot(x[b], 7)
    out = bytearray()
    for block in range((len(data) + 63) // 64):
        st = list(struct.unpack("<4I", b"expand 32-byte k") +
                  struct.unpack("<8I", key) + (initial_counter + block,) +
                  struct.unpack("<3I", nonce))
        w = st[:]
        for _ in range(10):
            qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13)
            qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
            qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12)
            qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
        ks = struct.pack("<16I", *[((w[i] + st[i]) & 0xffffffff)
                                   for i in range(16)])
        chunk = data[block * 64:(block + 1) * 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def derive(ss, label):
    return hmac.new(ss, f"OFFCHAINCOIN-PQ-DEMO-V1|{label}".encode(),
                    hashlib.sha256).digest()


def app_open(sealed, pay_sk, initial_counter=1):
    """Android Wallet.decryptKem + Crypto.open, reimplemented."""
    assert sealed.startswith(b"OCCPQKEM1")
    ct, rest = sealed[25:25 + 2189], sealed[25 + 2189:]
    ss = pq.kem_decap(pay_sk, ct)
    nonce, cipher, tag = rest[:12], rest[12:-32], rest[-32:]
    assert hmac.compare_digest(
        hmac.new(derive(ss, "mac"), nonce + cipher, hashlib.sha256).digest(),
        tag), "MAC must verify"
    return app_chacha20(derive(ss, "enc"), nonce, cipher, initial_counter)


def app_seal(package, pay_pk, initial_counter=1):
    """Android Wallet.encryptKem + Crypto.seal, reimplemented."""
    ct, ss = pq.kem_encap(pay_pk)
    nonce = secrets.token_bytes(12)
    cipher = app_chacha20(derive(ss, "enc"), nonce, package, initial_counter)
    tag = hmac.new(derive(ss, "mac"), nonce + cipher, hashlib.sha256).digest()
    fp = hashlib.sha256(pay_pk).hexdigest()[:16]
    return b"OCCPQKEM1" + fp.encode() + ct + nonce + cipher + tag


pay_pk, pay_sk = pq.kem_keygen()
coins = "".join(f"{1000 + i}//{'ab' * 32}//{'cd' * 64}\n"
                for i in range(1, 1001)).encode()

# 1. Server seal -> app-format open must yield the signed ZIP.
sealed = base64.b64decode(node.seal_endowment(pay_pk, coins))
package = app_open(sealed, pay_sk, initial_counter=1)
assert package[:4] == b"PK\x03\x04", package[:16]
with zipfile.ZipFile(io.BytesIO(package)) as z:
    assert set(z.namelist()) == {"coins.txt", "signature.bin",
                                  "pubkey.bin", "transfer-id.txt"}
    assert len(z.read("coins.txt").decode().splitlines()) == 1000
print("server seal -> app-format (counter 1) open OK")

# 2. App-format seal -> server chacha20 must decrypt it.
sealed2 = app_seal(package, pay_pk, initial_counter=1)
ct, rest = sealed2[25:25 + 2189], sealed2[25 + 2189:]
ss = pq.kem_decap(pay_sk, ct)
nonce, cipher, tag = rest[:12], rest[12:-32], rest[-32:]
assert hmac.compare_digest(
    hmac.new(derive(ss, "mac"), nonce + cipher, hashlib.sha256).digest(), tag)
assert node.chacha20(derive(ss, "enc"), nonce, cipher) == package
print("app-format (counter 1) seal -> server open OK")

# 3. Legacy counter-0 seal (existing node1 endowment): MAC verifies,
#    counter 1 is garbage, counter 0 is the ZIP (app legacy fallback).
sealed3 = app_seal(package, pay_pk, initial_counter=0)
assert app_open(sealed3, pay_sk, initial_counter=1)[:4] != b"PK\x03\x04"
assert app_open(sealed3, pay_sk, initial_counter=0) == package
print("legacy counter-0 seal: MAC ok, fallback counter 0 recovers ZIP")

# 4. Diagnostic test seals: server encapsulation to a payment public
# key must decapsulate/authenticate under app-format logic with the
# matching secret key (marker plaintext, counter 1), and must fail
# authentication with a wrong secret key. This is the exact split the
# field diagnostic relies on.
wrong_pk, wrong_sk = pq.kem_keygen()
for i in range(1, 6):
    test_sealed = governance.seal_test_file(pq, pay_pk, i, 5)
    assert test_sealed.startswith(
        b"OCCPQKEM1" + hashlib.sha256(pay_pk).hexdigest()[:16].encode())
    marker = app_open(test_sealed, pay_sk, initial_counter=1)
    assert marker.startswith(governance.TEST_SEAL_MARKER), marker
    assert f"file {i} of 5".encode() in marker, marker
    assert b"no coins" in marker, marker
    try:
        app_open(test_sealed, wrong_sk, initial_counter=1)
    except AssertionError as e:
        assert "MAC must verify" in str(e), e
    else:
        raise AssertionError("wrong secret key must fail authentication")
print("diagnostic test seals: 5/5 app-format open OK, wrong key rejected")

print("ALL SEALED FORMAT TESTS PASSED")
