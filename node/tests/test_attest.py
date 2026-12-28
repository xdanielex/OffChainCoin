#!/usr/bin/env python3
"""Synthetic Android Key Attestation chain test (openssl-generated).

Builds a root CA + leaf carrying a KeyDescription extension bound to
a challenge/package/pinned signer, then checks attest.py accepts it
and rejects wrong challenge, wrong signer, software level, and a
tampered chain. This simulates the TEE chain shape; real devices
chain to Google's root, which the operator configures.
"""
import os, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import attest

def der_len(n):
    if n < 128: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b
def tlv(tag, content): return bytes([tag]) + der_len(len(content)) + content
def seq(*parts): return tlv(0x30, b"".join(parts))
def st(*parts): return tlv(0x31, b"".join(parts))
def integer(n):
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80: b = b"\x00" + b
    return tlv(0x02, b)
def octet(b): return tlv(0x04, b)
def ctx(tag, content):  # constructed context [tag]
    if tag < 31:
        return bytes([0xA0 | tag]) + der_len(len(content)) + content
    # high-tag-number form
    enc = []
    t = tag
    while t:
        enc.append(t & 0x7F); t >>= 7
    enc.reverse()
    hdr = bytes([0xBF] + [x | 0x80 for x in enc[:-1]] + [enc[-1]])
    return hdr + der_len(len(content)) + content

def key_description(challenge, signer_hex, level=1, package=b"dev.offchaincoin.pqdemo"):
    app_id = seq(st(seq(octet(package), integer(30))),
                 st(octet(bytes.fromhex(signer_hex))))
    tee = seq(ctx(709, octet(app_id)))
    return seq(integer(4), integer(level), integer(4), integer(level),
               octet(challenge), octet(b""), seq(), tee)

def run(*args, **kw):
    subprocess.run(args, check=True, capture_output=True, **kw)

def make_chain(tmp, challenge, signer=attest.PINNED_SIGNER_SHA256, level=1):
    run("openssl", "ecparam", "-genkey", "-name", "prime256v1",
        "-noout", "-out", f"{tmp}/root.key")
    run("openssl", "req", "-new", "-x509", "-key", f"{tmp}/root.key",
        "-out", f"{tmp}/root.pem", "-days", "2", "-subj", "/CN=Test Root",
        "-addext", "basicConstraints=critical,CA:TRUE")
    run("openssl", "ecparam", "-genkey", "-name", "prime256v1",
        "-noout", "-out", f"{tmp}/leaf.key")
    run("openssl", "req", "-new", "-key", f"{tmp}/leaf.key",
        "-out", f"{tmp}/leaf.csr", "-subj", "/CN=Attested Key")
    ext = key_description(challenge, signer, level)
    with open(f"{tmp}/ext.cnf", "w") as f:
        f.write(f"1.3.6.1.4.1.11129.2.1.17=DER:{ext.hex()}\n")
    run("openssl", "x509", "-req", "-in", f"{tmp}/leaf.csr",
        "-CA", f"{tmp}/root.pem", "-CAkey", f"{tmp}/root.key",
        "-CAcreateserial", "-out", f"{tmp}/leaf.pem", "-days", "2",
        "-extfile", f"{tmp}/ext.cnf")
    leaf = attest.pem_to_der(open(f"{tmp}/leaf.pem", "rb").read())
    root = attest.pem_to_der(open(f"{tmp}/root.pem", "rb").read())
    return leaf, root

def oid_tlv(dotted):
    parts = [int(x) for x in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for v in parts[2:]:
        enc = [v & 0x7F]; v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F)); v >>= 7
        body += bytes(reversed(enc))
    return tlv(0x06, body)

def resign(leaf_der, key_path, tmp, issuer_raw=None, validity_raw=None):
    """Rebuild leaf TBS with replaced issuer/validity, re-sign ECDSA."""
    top = attest.parse_one(leaf_der)[0]
    tbs = top.children[0]
    parts = [c.raw for c in tbs.children]
    i = 1 if tbs.children[0].cls == 2 else 0
    if issuer_raw is not None:
        parts[i + 2] = issuer_raw
    if validity_raw is not None:
        parts[i + 3] = validity_raw
    new_tbs = seq(*parts)
    with open(f"{tmp}/tbs.der", "wb") as f: f.write(new_tbs)
    run("openssl", "dgst", "-sha256", "-sign", key_path,
        "-out", f"{tmp}/tbs.sig", f"{tmp}/tbs.der")
    sig = open(f"{tmp}/tbs.sig", "rb").read()
    alg = seq(oid_tlv("1.2.840.10045.4.3.2"))
    return seq(new_tbs, alg, tlv(0x03, b"\x00" + sig))

def dn_variant(subject_raw):
    """Same DN, legacy encoding: RDNs reversed, values PrintableString
    upper-cased with doubled spaces."""
    rdns = []
    for rdn in attest.parse_one(subject_raw)[0].children:
        atvs = []
        for atv in rdn.children:
            oid = attest.oid_str(atv.children[0])
            val = atv.children[1].content.decode().upper().replace(" ", "  ")
            atvs.append(seq(oid_tlv(oid), tlv(0x13, val.encode())))
        rdns.append(st(*atvs))
    return seq(*reversed(rdns))

def make_legacy_chain(tmp, challenge):
    """Legacy factory shape: RSA root -> EC intermediate -> EC leaf."""
    run("openssl", "genrsa", "-out", f"{tmp}/lroot.key", "2048")
    run("openssl", "req", "-new", "-x509", "-key", f"{tmp}/lroot.key",
        "-out", f"{tmp}/lroot.pem", "-days", "2",
        "-subj", "/C=US/O=Google LLC/CN=Hardware Attestation Root",
        "-addext", "basicConstraints=critical,CA:TRUE")
    run("openssl", "ecparam", "-genkey", "-name", "prime256v1",
        "-noout", "-out", f"{tmp}/inter.key")
    run("openssl", "req", "-new", "-key", f"{tmp}/inter.key",
        "-out", f"{tmp}/inter.csr",
        "-subj", "/C=US/O=Google LLC/CN=Attestation Intermediate")
    run("openssl", "x509", "-req", "-in", f"{tmp}/inter.csr",
        "-CA", f"{tmp}/lroot.pem", "-CAkey", f"{tmp}/lroot.key",
        "-CAcreateserial", "-out", f"{tmp}/inter.pem", "-days", "2",
        "-extfile", "/dev/stdin", input=b"basicConstraints=critical,CA:TRUE\n")
    run("openssl", "ecparam", "-genkey", "-name", "prime256v1",
        "-noout", "-out", f"{tmp}/lleaf.key")
    run("openssl", "req", "-new", "-key", f"{tmp}/lleaf.key",
        "-out", f"{tmp}/lleaf.csr", "-subj", "/CN=Attested Key")
    ext = key_description(challenge, attest.PINNED_SIGNER_SHA256)
    with open(f"{tmp}/lext.cnf", "w") as f:
        f.write(f"1.3.6.1.4.1.11129.2.1.17=DER:{ext.hex()}\n")
    run("openssl", "x509", "-req", "-in", f"{tmp}/lleaf.csr",
        "-CA", f"{tmp}/inter.pem", "-CAkey", f"{tmp}/inter.key",
        "-CAcreateserial", "-out", f"{tmp}/lleaf.pem", "-days", "2",
        "-extfile", f"{tmp}/lext.cnf")
    return tuple(attest.pem_to_der(open(f"{tmp}/{n}.pem", "rb").read())
                 for n in ("lleaf", "inter", "lroot"))


def main():
    challenge = bytes(range(32))
    with tempfile.TemporaryDirectory() as tmp:
        leaf, root = make_chain(tmp, challenge)
        cert, att = attest.verify_attestation([leaf], root, challenge)
        assert att["packages"] == [attest.PINNED_PACKAGE], att
        assert attest.PINNED_SIGNER_SHA256 in att["signer_digests"], att
        assert att["security_level"] == 1
        # Leaf-key signature over transcript (ECDSA P-256).
        transcript = b"OCC-ATTEST/1|" + challenge
        with open(f"{tmp}/msg", "wb") as f: f.write(transcript)
        run("openssl", "dgst", "-sha256", "-sign", f"{tmp}/leaf.key",
            "-out", f"{tmp}/sig", f"{tmp}/msg")
        sig = open(f"{tmp}/sig", "rb").read()
        assert attest.verify_signature(cert.spki, "1.2.840.10045.4.3.2",
                                       transcript, sig)
        assert not attest.verify_signature(cert.spki, "1.2.840.10045.4.3.2",
                                           transcript + b"x", sig)
        # Rejections.
        for name, fn in [
            ("wrong challenge", lambda: attest.verify_attestation(
                [leaf], root, b"\x00" * 32)),
            ("tampered leaf", lambda: attest.verify_attestation(
                [leaf[:-8] + b"\x00" * 8], root, challenge)),
        ]:
            try:
                fn(); raise AssertionError(name + " accepted")
            except Exception:
                pass
        leaf2, root2 = make_chain(tmp, challenge, signer="00" * 32)
        try:
            attest.verify_attestation([leaf2], root2, challenge)
            raise AssertionError("wrong signer accepted")
        except Exception:
            pass
        leaf3, root3 = make_chain(tmp, challenge, level=0)
        try:
            attest.verify_attestation([leaf3], root3, challenge)
            raise AssertionError("software level accepted")
        except Exception:
            pass
        attest.verify_attestation([leaf3], root3, challenge,
                                  allow_software=True)
        # Multi-root bundle (Google root rotation): chain verifies to
        # any trusted root; bundle PEM parsing round-trips.
        attest.verify_attestation([leaf], [root2, root3, root], challenge)
        try:
            attest.verify_attestation([leaf], [root2, root3], challenge)
            raise AssertionError("untrusted roots accepted")
        except Exception:
            pass
        import base64 as _b64
        def _pem(der):
            body = _b64.encodebytes(der).decode()
            return ("-----BEGIN CERTIFICATE-----\n" + body +
                    "-----END CERTIFICATE-----\n").encode()
        ders = attest.pem_bundle_to_ders(_pem(root) + _pem(root2))
        assert ders == [root, root2], "pem bundle parse"

        # Legacy factory chain: RSA root, intermediate, unordered /
        # root-included / duplicated presentation, DN encoding variant.
        lleaf, inter, lroot = make_legacy_chain(tmp, challenge)
        attest.verify_attestation([lleaf, inter], lroot, challenge)
        attest.verify_attestation([inter, lleaf], lroot, challenge)
        attest.verify_attestation(
            [lroot, lleaf, root2, inter, lleaf], [root, lroot], challenge)
        inter_cert = attest.Cert(inter)
        variant = dn_variant(inter_cert.subject)
        assert variant != inter_cert.subject
        assert attest.canonical_name(variant) == \
            attest.canonical_name(inter_cert.subject)
        leaf_variant = resign(lleaf, f"{tmp}/inter.key", tmp,
                              issuer_raw=variant)
        attest.verify_attestation([leaf_variant, inter], lroot, challenge)
        # Issuer name wholly different but signature path to the
        # trusted root genuine: signature graph is the evidence.
        other_dn = seq(st(seq(oid_tlv("2.5.4.3"),
                              tlv(0x0C, b"Totally Different"))))
        leaf_other = resign(lleaf, f"{tmp}/inter.key", tmp,
                            issuer_raw=other_dn)
        attest.verify_attestation([leaf_other, inter], lroot, challenge)
        # Expired leaf rejected even with a genuine signature path.
        past = seq(tlv(0x17, b"200101000000Z"), tlv(0x17, b"210101000000Z"))
        leaf_expired = resign(lleaf, f"{tmp}/inter.key", tmp,
                              validity_raw=past)
        try:
            attest.verify_attestation([leaf_expired, inter], lroot, challenge)
            raise AssertionError("expired leaf accepted")
        except Exception as e:
            assert "expired" in str(e), e
        # Leaf re-signed by an unrelated key: no path to trusted root.
        leaf_forged = resign(lleaf, f"{tmp}/leaf.key", tmp)
        try:
            attest.verify_attestation([leaf_forged, inter], lroot, challenge)
            raise AssertionError("forged leaf accepted")
        except Exception:
            pass
    print("ALL ATTEST TESTS PASSED")

if __name__ == "__main__":
    main()
