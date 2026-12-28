#!/usr/bin/env python3
"""Android Key Attestation verification, stdlib only.

Why: an HTTP server cannot prove which APK is calling from headers
or a claimed signer digest alone -- a cloned app can claim anything.
Android Key Attestation can: the device TEE/StrongBox issues a
certificate chain for a key generated with a server challenge, and
the attestation extension binds that challenge to the calling app's
package name and signing-certificate digest. This module verifies:
  chain signatures up to an operator-configured trusted root,
  attestation challenge == server nonce,
  attestationApplicationId package + signer digest == pinned values,
  leaf-key signature over the session transcript.
No root is bundled: the operator installs Google's hardware
attestation root PEM (OCC_ATTEST_ROOT_PEM) from Google's docs.
Enforcement without a root fails closed. Software-level attestation
(securityLevel 0) is rejected unless explicitly allowed for tests:
only TEE (1) / StrongBox (2) prove a genuine device keystore.
"""
import hashlib
import time
from datetime import datetime, timezone

PINNED_PACKAGE = "dev.offchaincoin.pqdemo"
PINNED_SIGNER_SHA256 = \
    "653c22c86689805b30a255ce058c84b7b339e34d3326475dcf0a9d8fd4da60b6"
ATTEST_OID = "1.3.6.1.4.1.11129.2.1.17"

# ---------- minimal DER parser ----------
class Der:
    __slots__ = ("tag", "cls", "cons", "content", "raw", "children")
    def __init__(self, tag, cls, cons, content, raw):
        self.tag, self.cls, self.cons = tag, cls, cons
        self.content, self.raw = content, raw
        self.children = parse_all(content) if cons else []
    def int(self):
        return int.from_bytes(self.content, "big", signed=True)

def parse_one(data, off=0):
    start = off
    b0 = data[off]; off += 1
    cls, cons, tag = b0 >> 6, bool(b0 & 0x20), b0 & 0x1F
    if tag == 0x1F:
        tag = 0
        while True:
            b = data[off]; off += 1
            tag = (tag << 7) | (b & 0x7F)
            if not b & 0x80:
                break
    lb = data[off]; off += 1
    if lb & 0x80:
        n = lb & 0x7F
        if n == 0 or n > 4:
            raise ValueError("bad der length")
        ln = int.from_bytes(data[off:off + n], "big"); off += n
    else:
        ln = lb
    content = data[off:off + ln]
    if len(content) != ln:
        raise ValueError("truncated der")
    node = Der.__new__(Der)
    node.tag, node.cls, node.cons = tag, cls, cons
    node.content, node.raw = content, data[start:off + ln]
    node.children = parse_all(content) if cons else []
    return node, off + ln

def parse_all(data):
    out, off = [], 0
    while off < len(data):
        node, off = parse_one(data, off)
        out.append(node)
    return out

def oid_str(node):
    b = node.content
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v); v = 0
    return ".".join(map(str, parts))

# ---------- signature verification (RSA PKCS1v15, ECDSA) ----------
_HASH = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
         "2.16.840.1.101.3.4.2.3": "sha512", "1.3.14.3.2.26": "sha1"}
_SIGALG = {  # oid -> (kind, hash)
    "1.2.840.113549.1.1.11": ("rsa", "sha256"),
    "1.2.840.113549.1.1.12": ("rsa", "sha384"),
    "1.2.840.113549.1.1.13": ("rsa", "sha512"),
    "1.2.840.10045.4.3.2": ("ecdsa", "sha256"),
    "1.2.840.10045.4.3.3": ("ecdsa", "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa", "sha512"),
}
_CURVES = {  # oid -> (p, a, b, gx, gy, n)
    "1.2.840.10045.3.1.7": (  # P-256
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
        0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
        0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551),
    "1.3.132.0.34": (  # P-384
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc,
        0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
        0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
        0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f,
        0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973),
}

def _ec_add(P, Q, p, a):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P; x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0: return None
    if P == Q:
        m = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (m * m - x1 - x2) % p
    return x3, (m * (x1 - x3) - y1) % p

def _ec_mul(k, P, p, a):
    R = None
    while k:
        if k & 1: R = _ec_add(R, P, p, a)
        P = _ec_add(P, P, p, a); k >>= 1
    return R

def parse_spki(spki):
    """Return ('rsa',(n,e)) or ('ecdsa',(curve_oid,(x,y)))."""
    alg, bits = spki.children[0], spki.children[1]
    alg_oid = oid_str(alg.children[0])
    key_bytes = bits.content[1:]  # skip unused-bits byte
    if alg_oid == "1.2.840.113549.1.1.1":
        seq = parse_one(key_bytes)[0]
        return "rsa", (seq.children[0].int(), seq.children[1].int())
    if alg_oid == "1.2.840.10045.2.1":
        curve_oid = oid_str(alg.children[1])
        if key_bytes[0] != 4:
            raise ValueError("compressed EC point unsupported")
        half = (len(key_bytes) - 1) // 2
        x = int.from_bytes(key_bytes[1:1 + half], "big")
        y = int.from_bytes(key_bytes[1 + half:], "big")
        return "ecdsa", (curve_oid, (x, y))
    raise ValueError("unsupported key algorithm " + alg_oid)

def verify_signature(spki, sig_alg_oid, data, sig):
    kind, hname = _SIGALG.get(sig_alg_oid, (None, None))
    if not kind:
        raise ValueError("unsupported signature algorithm " + sig_alg_oid)
    digest = hashlib.new(hname, data).digest()
    kkind, key = parse_spki(spki)
    if kind == "rsa" and kkind == "rsa":
        n, e = key
        k = (n.bit_length() + 7) // 8
        if len(sig) != k:
            return False
        em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
        prefix = {"sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
                  "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
                  "sha512": bytes.fromhex("3051300d060960864801650304020305000440")}[hname]
        expect = b"\x00\x01" + b"\xff" * (k - len(prefix) - len(digest) - 3) \
            + b"\x00" + prefix + digest
        return em == expect
    if kind == "ecdsa" and kkind == "ecdsa":
        curve_oid, Q = key
        if curve_oid not in _CURVES:
            raise ValueError("unsupported curve " + curve_oid)
        p, a, b, gx, gy, order = _CURVES[curve_oid]
        seq = parse_one(sig)[0]
        r, s = seq.children[0].int(), seq.children[1].int()
        if not (1 <= r < order and 1 <= s < order):
            return False
        z = int.from_bytes(digest, "big")
        excess = len(digest) * 8 - order.bit_length()
        if excess > 0:
            z >>= excess
        w = pow(s, -1, order)
        P = _ec_add(_ec_mul(z * w % order, (gx, gy), p, a),
                    _ec_mul(r * w % order, Q, p, a), p, a)
        return P is not None and P[0] % order == r
    return False

# ---------- certificate ----------
def _parse_time(node):
    """UTCTime / GeneralizedTime -> epoch seconds (UTC)."""
    txt = node.content.decode("ascii")
    if txt.endswith("Z"):
        body, offset = txt[:-1], 0
    else:
        for sign in "+-":
            if sign in txt[8:]:
                body, _, off = txt.partition(sign)
                offset = (int(off[:2]) * 3600 + int(off[2:4]) * 60) * \
                    (1 if sign == "+" else -1)
                break
        else:
            body, offset = txt, 0
    body = body.split(".")[0].split(",")[0]
    if node.tag == 23:  # UTCTime YYMMDDHHMMSS
        year = int(body[:2])
        year += 2000 if year < 50 else 1900
        rest = body[2:]
    else:               # GeneralizedTime YYYYMMDDHHMMSS
        year, rest = int(body[:4]), body[4:]
    dt = datetime(year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]),
                  int(rest[6:8]), int(rest[8:10] or 0),
                  tzinfo=timezone.utc)
    return dt.timestamp() - offset

def canonical_name(raw):
    """DN canonical form for issuer/subject comparison.

    Legacy factory chains encode the same name with different string
    types (UTF8 vs Printable/Teletex/BMP), case, spacing or RDN order;
    byte equality rejects genuine chains. Normalise all of those.
    This is only a preference signal: the chain itself is built by
    signature verification (see verify_chain)."""
    def norm(node):
        tag, b = node.tag, node.content
        try:
            if tag == 12:    txt = b.decode("utf-8")
            elif tag == 30:  txt = b.decode("utf-16-be")
            elif tag == 28:  txt = b.decode("utf-32-be")
            elif tag == 20:  txt = b.decode("latin-1")
            else:            txt = b.decode("ascii")
        except Exception:
            return ("hex", b.hex())
        return " ".join(txt.casefold().split())
    rdns = []
    for rdn in parse_one(raw)[0].children:
        atvs = tuple(sorted(
            (oid_str(atv.children[0]), norm(atv.children[1]))
            for atv in rdn.children))
        rdns.append(atvs)
    return tuple(sorted(rdns))

class Cert:
    def __init__(self, der):
        self.der = der
        top = parse_one(der)[0]
        self.tbs, alg, sigbits = top.children
        self.sig_alg = oid_str(alg.children[0])
        self.signature = sigbits.content[1:]
        ch = self.tbs.children
        i = 1 if ch[0].cls == 2 else 0  # optional [0] version
        self.serial = ch[i].int()
        self.issuer = ch[i + 2].raw
        self.subject = ch[i + 4].raw
        validity = ch[i + 3].children
        self.not_before = _parse_time(validity[0])
        self.not_after = _parse_time(validity[1])
        self.spki = ch[i + 5]
        self.extensions = {}
        for node in ch[i + 6:]:
            if node.cls == 2 and node.tag == 3:
                for ext in node.children[0].children:
                    self.extensions[oid_str(ext.children[0])] = \
                        ext.children[-1].content

def verify_chain(chain_der, root_der, now=None):
    """Build a signature path from the attestation leaf to a trusted
    root; return the leaf Cert.

    The presented chain is NOT assumed leaf-first, complete or free of
    duplicates/extras, and issuer/subject names are NOT compared byte
    for byte: legacy factory (pre-CA1) chains from some OEMs arrive
    unordered, include the root, or encode the issuer DN differently
    from the parent subject DN, which used to fail here with
    "issuer/subject mismatch" on a genuine phone. Instead every
    presented certificate plus the trusted roots form a graph whose
    edges are verified signatures; a path from a leaf carrying the
    attestation extension to a self-signed trusted root, all within
    validity, is accepted. Canonical-name matches are preferred when
    several parents verify, but the signature is the evidence."""
    if not chain_der:
        raise ValueError("empty chain")
    if now is None:
        now = time.time()
    roots = root_der if isinstance(root_der, (list, tuple)) else [root_der]
    root_ders = set(roots)
    pool, seen = [], set()
    for der in list(chain_der) + list(roots):
        if der not in seen:
            seen.add(der)
            pool.append(Cert(der))
    errors = []

    def valid(cert):
        if now < cert.not_before:
            errors.append("certificate not yet valid")
            return False
        if now > cert.not_after:
            errors.append("certificate expired")
            return False
        return True

    _signed_memo = {}
    _name_memo = {}
    def _cname(raw):
        if raw not in _name_memo:
            _name_memo[raw] = canonical_name(raw)
        return _name_memo[raw]
    def signed_by(child, parent):
        # Graph search revisits edges; ECDSA verify is ~50 ms in
        # pure Python, so memoise per (child,parent) pair.
        key = (child.der, parent.der)
        if key not in _signed_memo:
            try:
                _signed_memo[key] = verify_signature(
                    parent.spki, child.sig_alg, child.tbs.raw,
                    child.signature)
            except Exception:
                _signed_memo[key] = False
        return _signed_memo[key]

    def search(cert, visited, depth):
        if not valid(cert):
            return None
        if cert.der in root_ders:
            if signed_by(cert, cert):
                return [cert]
            errors.append("trusted root is not self-signed")
            return None
        if depth >= 12:
            return None
        parents = [c for c in pool
                   if c.der not in visited and signed_by(cert, c)]
        parents.sort(key=lambda c: (
            _cname(cert.issuer) != _cname(c.subject),
            c.der not in root_ders))
        for parent in parents:
            path = search(parent, visited | {parent.der}, depth + 1)
            if path is not None:
                return [cert] + path
        return None

    presented = pool[:len({d for d in chain_der})]
    leaves = [c for c in presented if ATTEST_OID in c.extensions] \
        or presented[:1]
    for leaf in leaves:
        if search(leaf, {leaf.der}, 0) is not None:
            return leaf
    if errors:
        raise ValueError(errors[0])
    raise ValueError(
        "no signature path from attestation leaf to a trusted root")

def parse_attestation(leaf):
    """Return dict(challenge, security_level, packages, signer_digests)."""
    ext = leaf.extensions.get(ATTEST_OID)
    if ext is None:
        raise ValueError("no attestation extension")
    kd = parse_one(ext)[0]  # KeyDescription sequence
    f = kd.children
    # version, secLevel, kmVersion, kmSecLevel, challenge, uniqueId,
    # softwareEnforced, teeEnforced
    out = {"security_level": f[1].int(), "challenge": f[4].content,
           "packages": [], "signer_digests": []}
    for auth_list in f[6:8]:
        for node in auth_list.children:
            if node.cls == 2 and node.tag == 709:  # attestationApplicationId
                inner = parse_one(node.content)[0]
                # [709] EXPLICIT OCTET STRING wrapping AttestationApplicationId
                app_id = parse_one(inner.content)[0] if inner.tag == 4 else inner
                for pkg in app_id.children[0].children:
                    out["packages"].append(pkg.children[0].content.decode())
                for d in app_id.children[1].children:
                    out["signer_digests"].append(d.content.hex())
    return out

def verify_attestation(chain_der, root_der, challenge,
                       package=PINNED_PACKAGE,
                       signer=PINNED_SIGNER_SHA256,
                       allow_software=False):
    # root_der may be one DER root or a list: Google rotated roots in
    # 2026 (legacy RSA factory root, Key Attestation CA1 P-384, PQC
    # root), so operators install the whole published bundle and a
    # chain is accepted if it verifies to any trusted root.
    roots = root_der if isinstance(root_der, (list, tuple)) else [root_der]
    try:
        leaf = verify_chain(chain_der, roots)
    except Exception as e:
        raise ValueError(f"chain verifies to no trusted root: {e}")
    att = parse_attestation(leaf)
    if att["challenge"] != challenge:
        raise ValueError("attestation challenge mismatch")
    if att["security_level"] == 0 and not allow_software:
        raise ValueError("software attestation not accepted")
    if package not in att["packages"]:
        raise ValueError("attestation package mismatch")
    if signer.lower() not in [d.lower() for d in att["signer_digests"]]:
        raise ValueError("attestation signer digest mismatch")
    return leaf, att

def pem_to_der(pem_bytes):
    import base64
    body = b"".join(l.strip() for l in pem_bytes.splitlines()
                    if l.strip() and not l.startswith(b"-----"))
    return base64.b64decode(body)

def pem_bundle_to_ders(pem_bytes):
    """All certificates in a PEM bundle (Google root rotation)."""
    ders, cur = [], None
    for line in pem_bytes.splitlines():
        line = line.strip()
        if line.startswith(b"-----BEGIN"):
            cur = []
        elif line.startswith(b"-----END"):
            if cur is not None:
                ders.append(pem_to_der(b"\n".join(cur)))
            cur = None
        elif cur is not None and line:
            cur.append(line)
    if not ders:
        raise ValueError("no certificate in PEM bundle")
    return ders
