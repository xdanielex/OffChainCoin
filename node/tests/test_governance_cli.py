#!/usr/bin/env python3
"""End-to-end governance CLI test with three local validator processes.

Join/endowment/test-seal, then self-generated distributed add-coins
(request 10 among 3 nodes issues 9, 3 each, remainder unissued;
proposer submits no fingerprints/seeds, each operator prepare-share
locally, missing share cannot vote/execute, substitution rejected,
1/3 does not execute, 2/3 does; each share opens only with that
operator's distinct payment secret key; missing key refused),
exclude (self-vote rejected, both others execute), rejoin with zero
second endowment, and operator email notification via a fake SMTP
server (voter-only, deduped, no secrets/payment public key in mail).
Asserts CLI output exposes no secret keys/seeds/sealed blob.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import shutil
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SB = "/tmp/occ-governance-cli-test"
PORTS = [18890, 18891, 18892]
BASES = [f"http://127.0.0.1:{p}" for p in PORTS]
subprocess.run(["rm", "-rf", SB], check=True)
subprocess.run(
    ["bash", os.path.join(ROOT, "install.sh"), "--prefix", f"{SB}/node0",
     "--port", str(PORTS[0]), "--skip-apt", "--no-systemd", "--no-firewall",
     "--public-url", BASES[0], "--node-name", "node0"],
    check=True, stdout=subprocess.DEVNULL)

procs = []

# --- Fake SMTP server capturing notification emails ---
MAIL = []
MAIL_LOCK = threading.Lock()


class FakeSMTP(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 fake.smtp ESMTP\r\n")
        mail_from, rcpts, data_lines, in_data = "", [], [], False
        while True:
            line = self.rfile.readline()
            if not line:
                break
            text = line.decode(errors="replace").rstrip("\r\n")
            if in_data:
                if text == ".":
                    in_data = False
                    with MAIL_LOCK:
                        MAIL.append({"from": mail_from, "rcpts": list(rcpts),
                                     "data": "\n".join(data_lines)})
                    self.wfile.write(b"250 OK queued\r\n")
                else:
                    data_lines.append(text[1:] if text.startswith("..") else text)
                continue
            upper = text.upper()
            if upper.startswith(("EHLO", "HELO")):
                self.wfile.write(b"250-fake.smtp\r\n250 AUTH PLAIN LOGIN\r\n")
            elif upper.startswith("AUTH"):
                self.wfile.write(b"235 Authentication successful\r\n")
            elif upper.startswith("MAIL FROM:"):
                mail_from = text[10:].strip()
                self.wfile.write(b"250 OK\r\n")
            elif upper.startswith("RCPT TO:"):
                rcpts.append(text[8:].strip())
                self.wfile.write(b"250 OK\r\n")
            elif upper == "DATA":
                in_data, data_lines = True, []
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif upper == "QUIT":
                self.wfile.write(b"221 Bye\r\n")
                break
            else:
                self.wfile.write(b"250 OK\r\n")


smtp_server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeSMTP)
smtp_server.daemon_threads = True
SMTP_PORT = smtp_server.server_address[1]
threading.Thread(target=smtp_server.serve_forever, daemon=True).start()
OPERATOR_EMAILS = ["operator0@example.org", "operator1@example.org", ""]


def mail_to(recipient, needle=None):
    with MAIL_LOCK:
        return [m for m in MAIL
                if any(recipient in r for r in m["rcpts"])
                and (needle is None or needle in m["data"])]


def wait_mail(recipient, needle, count=1, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        found = mail_to(recipient, needle)
        if len(found) >= count:
            return found
        time.sleep(0.2)
    raise AssertionError(
        f"expected {count} mail(s) to {recipient} containing {needle!r}, "
        f"got {len(mail_to(recipient, needle))}")


def health(base):
    try:
        with urllib.request.urlopen(base + "/health", timeout=2) as r:
            return json.loads(r.read()).get("esito") == "OK"
    except Exception:
        return False


def start(i):
    home = f"{SB}/node{i}"
    if i:
        os.makedirs(f"{home}/data", exist_ok=True)
        shutil.copytree(f"{SB}/node0/app", f"{home}/app", dirs_exist_ok=True)
        shutil.copytree(f"{SB}/node0/lib", f"{home}/lib", dirs_exist_ok=True)
        shutil.copy(f"{SB}/node0/data/admin-token", f"{home}/data/admin-token")
    env = dict(
        os.environ,
        OCC_HOME=home,
        OCC_PQ_LIB=f"{home}/lib/liboffchaincoin_pq.so",
        OCC_HOST="127.0.0.1",
        OCC_PORT=str(PORTS[i]),
        OCC_NODE_NAME=f"node{i}",
        OCC_PUBLIC_URL=BASES[i],
        OCC_BOOTSTRAP_URL=BASES[0] if i else "",
        OCC_ADMIN_TOKEN=open(f"{home}/data/admin-token").read().strip(),
        OCC_OPERATOR_EMAIL=OPERATOR_EMAILS[i],
        OCC_SMTP_HOST="127.0.0.1",
        OCC_SMTP_PORT=str(SMTP_PORT),
        OCC_SMTP_USER="notify@example.org",
        OCC_SMTP_PASSWORD="fake-test-password",
        OCC_SMTP_FROM="offchaincoin@example.org",
        OCC_SMTP_TLS="none",
        OCC_NOTIFY_REMINDER_HOURS="24",
        OCC_RATE_GOVERNANCE_PER_MIN="1000",OCC_RATE_INTERNAL_PER_MIN="10000",OCC_GLOBAL_RATE_INTERNAL_PER_MIN="10000",OCC_GLOBAL_RATE_GOVERNANCE_PER_MIN="10000",
    )
    _anchor=json.load(open(f"{SB}/node0/data/node-identity.json"))
    env["OCC_ANCHOR_FP"]=_anchor["fingerprint"]
    env["OCC_ANCHOR_SIGN_PK_B64"]=_anchor["sign_pk"]
    # node.env is what the installed CLI reads for routing defaults.
    with open(f"{home}/node.env", "w") as f:
        for key in ("OCC_HOME", "OCC_PQ_LIB", "OCC_NODE_NAME",
                    "OCC_PUBLIC_URL", "OCC_BOOTSTRAP_URL",
                    "OCC_ANCHOR_FP", "OCC_ANCHOR_SIGN_PK_B64"):
            f.write(f"{key}={env[key]}\n")
    if i:
        subprocess.run([sys.executable, f"{home}/app/node.py", "--init"],
                       env=env, check=True, capture_output=True)
    proc = subprocess.Popen(
        [sys.executable, f"{home}/app/node.py"], env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(proc)
    for _ in range(60):
        if health(BASES[i]):
            return env
        time.sleep(0.2)
    raise RuntimeError(f"node{i} did not start")


def cli(i, *args, expect_ok=True):
    home = f"{SB}/node{i}"
    _anchor=json.load(open(f"{SB}/node0/data/node-identity.json"))
    env = dict(os.environ, OCC_HOME=home,
               OCC_PQ_LIB=f"{home}/lib/liboffchaincoin_pq.so",
               OCC_ANCHOR_FP=_anchor["fingerprint"],
               OCC_ANCHOR_SIGN_PK_B64=_anchor["sign_pk"])
    result = subprocess.run(
        [sys.executable, f"{home}/app/governance.py", *args],
        env=env, check=False, capture_output=True, text=True)
    if expect_ok and result.returncode != 0:
        raise AssertionError(
            f"CLI {args} failed: {result.stdout} {result.stderr}")
    if not expect_ok:
        assert result.returncode != 0, (args, result.stdout)
    # No secret material may ever reach stdout/stderr.
    identity = json.load(open(f"{home}/data/node-identity.json"))
    for secret in (identity["sign_sk"], identity["kem_sk"]):
        assert secret not in result.stdout + result.stderr
    assert "sealed_b64" not in result.stdout
    return json.loads(result.stdout) if result.stdout.strip() else {
        "error": result.stderr.strip()}


def wait_executed(i, pid, timeout=20):
    """Votes are cast on each operator's own node and converge by
    gossip, so execution may land a moment after the second vote."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        listed = cli(i, "proposals")
        for prop in listed["proposals"]:
            if prop["id"] == pid and prop["status"] == "executed":
                return json.loads(prop["result"] or "{}")
        time.sleep(0.3)
    raise AssertionError(f"proposal {pid} not executed on node{i}")


try:
    env0 = start(0)
    start(1)
    sys.path.insert(0, f"{SB}/node0/app")
    os.environ["OCC_PQ_LIB"] = env0["OCC_PQ_LIB"]
    from pqlib import load
    from governance import seal_plaintext
    pq = load()
    pay_keys = [pq.kem_keygen() for _ in range(3)]
    pay_pk, pay_sk = pay_keys[1]
    pay_fp = hashlib.sha256(pay_pk).hexdigest()[:16]
    key_files = []
    for i, (pk_i, _sk_i) in enumerate(pay_keys):
        payload = "OCCPQKEY1//{}//{}".format(
            hashlib.sha256(pk_i).hexdigest()[:16],
            base64.urlsafe_b64encode(pk_i).decode().rstrip("="))
        kf = f"{SB}/payment-key-{i}.txt"
        with open(kf, "w") as f:
            f.write(payload + "\n")
        key_files.append(kf)
    key_file = key_files[1]

    identity1 = cli(1, "identity")
    assert identity1["name"] == "node1" and identity1["bootstrap_url"] == BASES[0]

    proposal = cli(1, "join", "--payment-key-file", key_file)
    assert proposal["esito"] == "OK", proposal
    assert proposal["votes_needed"] == 1, proposal
    assert proposal["payment_key_fingerprint"] == pay_fp, proposal
    pid = proposal["proposal_id"]
    print("CLI join proposal OK", pid)

    # Email notification: node0 is the only voter, node1 candidate is
    # not notified; resubmitting the same proposal must not re-email.
    join_mail = wait_mail(OPERATOR_EMAILS[0], pid)
    assert "governance vote needed: join" in join_mail[0]["data"]
    assert "fake-smtp-password-for-test" not in join_mail[0]["data"]
    assert base64.b64encode(pay_pk).decode() not in join_mail[0]["data"]
    again_join = cli(1, "join", "--payment-key-file", key_file)
    assert again_join["proposal_id"] == pid
    time.sleep(6)
    assert len(mail_to(OPERATOR_EMAILS[0], pid)) == 1, mail_to(
        OPERATOR_EMAILS[0], pid)
    assert mail_to(OPERATOR_EMAILS[1], pid) == []
    print("email notification voter-only + dedupe OK")

    listed = cli(0, "proposals")
    assert any(p["id"] == pid and p["type"] == "join"
               for p in listed["proposals"]), listed
    # Huge public keys are stripped from displayed proposals.
    assert "payment_kem_pk" not in json.dumps(listed)

    vote = cli(0, "vote", "--proposal-id", pid, "--approve")
    assert vote["result"]["joined"] == identity1["fingerprint"], vote
    assert vote["result"]["endowment"] == 1000, vote
    assert vote["result"]["coin_end"] - vote["result"]["coin_start"] == 999
    print("CLI vote OK, endowment range",
          vote["result"]["coin_start"], "-", vote["result"]["coin_end"])

    out = f"{SB}/offchaincoin-sealed.zip"
    endowment = cli(1, "endowment", "--out", out)
    assert endowment["coins"] == 1000, endowment
    sealed = open(out, "rb").read()
    assert sealed.startswith(b"OCCPQKEM1" + pay_fp.encode()), sealed[:25]
    assert oct(os.stat(out).st_mode)[-3:] == "600"
    print("CLI endowment OK: app-importable sealed file,", len(sealed), "bytes")

    # Diagnostic test seals: marker files, no coins, sanitized output
    # (fingerprint/sizes/hashes only, never the public key itself).
    test_dir = f"{SB}/test-seals"
    diagnostic = cli(1, "test-seal", "--payment-key-file", key_file,
                     "--count", "5", "--out-dir", test_dir)
    assert diagnostic["esito"] == "OK", diagnostic
    assert diagnostic["payment_key_fingerprint"] == pay_fp, diagnostic
    assert diagnostic["count"] == 5 and len(diagnostic["files"]) == 5
    assert base64.urlsafe_b64encode(pay_pk).decode().rstrip("=") \
        not in json.dumps(diagnostic)
    for i, info in enumerate(diagnostic["files"], 1):
        assert info["name"] == f"test-seal-{i}.zip", info
        data = open(info["path"], "rb").read()
        assert data.startswith(b"OCCPQKEM1" + pay_fp.encode()), data[:25]
        assert info["bytes"] == len(data), info
        assert info["sha256"] == hashlib.sha256(data).hexdigest(), info
        assert oct(os.stat(info["path"]).st_mode)[-3:] == "600"
    print("CLI test-seal OK: 5 diagnostic files,", diagnostic["files"][0]["bytes"],
          "bytes each")

    # Third node joins: majority of node0+node1, one vote is not enough.
    start(2)
    identity2 = cli(2, "identity")
    join2 = cli(2, "join", "--payment-key-file", key_files[2])
    assert join2["votes_needed"] == 2, join2
    # Both voters are emailed (node1 learns it via gossip); candidate
    # node2 has no operator email configured.
    wait_mail(OPERATOR_EMAILS[0], join2["proposal_id"])
    wait_mail(OPERATOR_EMAILS[1], join2["proposal_id"])
    vote = cli(0, "vote", "--proposal-id", join2["proposal_id"], "--approve")
    assert vote["result"] is None, vote
    cli(1, "vote", "--proposal-id", join2["proposal_id"], "--approve")
    result = wait_executed(1, join2["proposal_id"])
    assert result["joined"] == identity2["fingerprint"], result
    assert result["endowment"] == 1000, result
    print("CLI join node2 OK (majority, gossip email)")

    # Distributed add-coins: node0 has no registered operator key yet
    # (it never joined), so issuance must be refused with no files.
    missing = cli(0, "add-coins", "--amount", "10",
                  "--reason", "test issuance", expect_ok=False)
    assert "no registered operator payment key" in missing["error"], missing
    reg = cli(0, "register-payment-key",
              "--payment-key-file", key_files[0])
    assert reg["payment_key_fingerprint"] == hashlib.sha256(
        pay_keys[0][0]).hexdigest()[:16], reg
    # Registration gossips: wait until node1 sees node0 payment key.
    deadline = time.time() + 15
    while True:
        with urllib.request.urlopen(BASES[1] + "/servers", timeout=2) as r:
            servers = json.loads(r.read())["servers"]
        if all(x.get("payment_kem_pk") for x in servers):
            break
        assert time.time() < deadline, servers
        time.sleep(0.3)
    print("register-payment-key + gossip OK")

    # Request 10 among 3: draft only, issue 9, 3 each, remainder 1.
    add = cli(0, "add-coins", "--amount", "10", "--reason", "test issuance")
    assert add["status"] == "preparing", add
    assert add["requested_amount"] == 10 and add["issued_amount"] == 9, add
    assert add["unissued_remainder"] == 1 and add["per_node_share"] == 3, add
    assert add["votes_needed"] == 2 and add["coin_end"] - add["coin_start"] == 8, add
    assert [sh["amount"] for sh in add["shares"]] == [3, 3, 3], add
    assert all("sealed_file" not in sh and "coins" not in sh for sh in add["shares"]), add
    assert len(add["missing_shares"]) == 3 and add["prepared_shares"] == [], add
    wait_mail(OPERATOR_EMAILS[0], add["proposal_id"])
    wait_mail(OPERATOR_EMAILS[1], add["proposal_id"])
    add_mail = mail_to(OPERATOR_EMAILS[0], add["proposal_id"])[0]["data"]
    assert "prepare your issuance/replacement share" in add_mail, add_mail
    assert "Requested amount: 10" in add_mail and "Issued amount: 9" in add_mail, add_mail
    assert "Unissued remainder: 1" in add_mail, add_mail
    # Missing shares: voting is blocked, nothing can execute.
    blocked = cli(0, "vote", "--proposal-id", add["proposal_id"],
                  "--approve", expect_ok=False)
    assert blocked.get("error") == "shares_incomplete", blocked
    listed = cli(0, "proposals")
    prop = [p for p in listed["proposals"] if p["id"] == add["proposal_id"]][0]
    assert prop["status"] == "preparing" and "coins" not in prop["payload"], prop
    assert prop["payload"]["requested_amount"] == 10, prop
    # Every operator generates only their own share on their own node.
    identities = [cli(i, "identity")["fingerprint"] for i in range(3)]
    prepared = {}
    for i in range(3):
        out_share = f"{SB}/add-coins-share-{i}.zip"
        prep = cli(i, "prepare-share", "--proposal-id", add["proposal_id"],
                   "--out", out_share)
        assert prep["node_fp"] == identities[i], prep
        assert prep["amount"] == 3, prep
        assert oct(os.stat(out_share).st_mode)[-3:] == "600"
        prepared[identities[i]] = prep
        if i < 2:
            assert prep["status"] == "preparing", prep
            blocked = cli(0, "vote", "--proposal-id", add["proposal_id"],
                          "--approve", expect_ok=False)
            assert blocked.get("error") == "shares_incomplete", blocked
    # Share gossip is eventual (sealed internal transport): wait for
    # node2 to see all shares and open the proposal.
    deadline = time.time() + 30
    while True:
        listed = cli(2, "proposals")
        prop = [x for x in listed["proposals"] if x["id"] == add["proposal_id"]][0]
        if prop["status"] == "open" and prop["missing_shares"] == []:
            break
        assert time.time() < deadline, prop
        time.sleep(0.5)
    # Duplicate CLI prepare and signed substitution are both rejected.
    dup = cli(0, "prepare-share", "--proposal-id", add["proposal_id"],
              "--out", f"{SB}/dup-share.zip", expect_ok=False)
    assert "already prepared" in dup["error"], dup
    def signed_gov(i, path, obj):
        ident = json.load(open(f"{SB}/node{i}/data/node-identity.json"))
        sk = base64.b64decode(ident["sign_sk"]); pk = base64.b64decode(ident["sign_pk"])
        msg = b"OCCPQ_GOVERNANCE_V1|" + path.encode() + b"|" + json.dumps(
            obj, sort_keys=True, separators=(",", ":")).encode()
        body = {**obj, "signer_pk": base64.b64encode(pk).decode(),
                "signature": base64.b64encode(pq.sign(sk, pk, msg)).decode()}
        kem = base64.b64decode(ident["kem_pk"])
        sealed = seal_plaintext(pq, kem, json.dumps(
            body, sort_keys=True, separators=(",", ":")).encode())
        req = urllib.request.Request(BASES[i] + path,
            data=json.dumps({"sealed_b64": base64.b64encode(sealed).decode()}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())
    alloc0 = [sh for sh in add["shares"] if sh["node_fp"] == identities[0]][0]
    fake_share = {"proposal_id": add["proposal_id"], "node_fp": identities[0],
        "amount": 3, "coin_start": alloc0["coin_start"], "coin_end": alloc0["coin_end"],
        "payment_key_fingerprint": alloc0["payment_key_fingerprint"],
        "coins": [{"id": cid, "fingerprint": hashlib.sha512(f"fake{cid}".encode()).hexdigest()}
                  for cid in range(alloc0["coin_start"], alloc0["coin_end"] + 1)]}
    code, resp = signed_gov(0, "/governance/prepare-share", {"payload": fake_share})
    assert code == 409 and resp["error"] == "share_conflict", resp
    # Proposer cannot submit a share allocated to another node.
    alloc1 = [sh for sh in add["shares"] if sh["node_fp"] == identities[1]][0]
    fake_share.update({"node_fp": identities[1], "coin_start": alloc1["coin_start"],
        "coin_end": alloc1["coin_end"], "payment_key_fingerprint": alloc1["payment_key_fingerprint"],
        "coins": [{"id": cid, "fingerprint": hashlib.sha512(f"fake{cid}".encode()).hexdigest()}
                  for cid in range(alloc1["coin_start"], alloc1["coin_end"] + 1)]})
    code, resp = signed_gov(0, "/governance/prepare-share", {"payload": fake_share})
    assert code == 403 and resp["error"] == "share_not_allocated_to_signer", resp
    # Legacy proposer-generated proposal is disabled for new proposals.
    code, resp = signed_gov(0, "/governance/propose", {"type": "add_coins", "payload": {
        "distribution_version": 2, "coins": [{"id": 999999,
        "fingerprint": hashlib.sha512(b"legacy").hexdigest()}]}})
    assert code == 400 and resp["error"] == "bad_proposal", resp
    # Now votable: 1/3 open, 2/3 executed.
    vote = cli(0, "vote", "--proposal-id", add["proposal_id"], "--approve")
    assert vote["result"] is None, vote
    cli(1, "vote", "--proposal-id", add["proposal_id"], "--approve")
    result = wait_executed(1, add["proposal_id"])
    assert result["added"] == list(range(add["coin_start"], add["coin_end"] + 1)), result
    assert result["issued_amount"] == 9 and result["unissued_remainder"] == 1, result

    def open_sealed_file(path, secret_key):
        sealed = open(path, "rb").read()
        kem_ct, rest = sealed[25:25 + 2189], sealed[25 + 2189:]
        ss = pq.kem_decap(secret_key, kem_ct)
        def derive(label):
            return hmac.new(
                ss, f"OFFCHAINCOIN-PQ-DEMO-V1|{label}".encode(),
                hashlib.sha256).digest()
        nonce, cipher, tag = rest[:12], rest[12:-32], rest[-32:]
        if not hmac.compare_digest(
                hmac.new(derive("mac"), nonce + cipher,
                         hashlib.sha256).digest(), tag):
            return None
        src = open(os.path.join(ROOT, "tests", "test_sealed_format.py")).read()
        ns = {"struct": __import__("struct")}
        exec(src[src.index("def app_chacha20"):src.index("def derive")], ns)
        return ns["app_chacha20"](derive("enc"), nonce, cipher, 1)

    share_by_node = {sh["node_fp"]: {**sh, "sealed_file": prepared[sh["node_fp"]]["sealed_file"]}
                     for sh in add["shares"]}
    all_lines = []
    for i in range(3):
        sh = share_by_node[identities[i]]
        package = open_sealed_file(sh["sealed_file"], pay_keys[i][1])
        assert package[:4] == b"PK\x03\x04", package[:16]
        with zipfile.ZipFile(io.BytesIO(package)) as z:
            coins_text = z.read("coins.txt").decode()
            sig = z.read("signature.bin")
            issuer_pk = z.read("pubkey.bin")
            tid = z.read("transfer-id.txt").decode()
        lines = [line for line in coins_text.splitlines() if line]
        all_lines.extend(lines)
        assert [int(line.split("//")[0]) for line in lines] == list(
            range(sh["coin_start"], sh["coin_end"] + 1)), lines
        assert pq.verify(
            issuer_pk,
            b"OFFCHAINCOIN-PQ-COIN-BATCH/1|" + tid.encode() + b"|" +
            coins_text.encode(), sig)
        # Another operator's distinct key cannot open this share.
        assert open_sealed_file(
            sh["sealed_file"], pay_keys[(i + 1) % 3][1]) is None
    assert len(all_lines) == 9
    for line in all_lines:
        seed = line.split("//")[1]
        assert all(seed not in m["data"] for m in MAIL)
    # Proposer never saw other operators' seeds: not in draft output,
    # proposal listing, or any email.
    proposer_visible = json.dumps(add) + json.dumps(listed)
    for line in all_lines:
        seed = line.split("//")[1]
        assert seed not in proposer_visible
    print("CLI self-generated add-coins OK: 10 requested, 9 issued 3/3/3, "
          "remainder unissued, missing/substitution blocked, shares own-key only")

    # Overlap protection: explicit start below next id is refused.
    cli(0, "add-coins", "--amount", "3", "--start-id", "1",
        "--reason", "overlap", expect_ok=False)
    # Expiry cleanup: short-lived draft reserves a range, expires,
    # prepare is rejected and the same range can be drafted again.
    with urllib.request.urlopen(BASES[0] + "/servers", timeout=2) as r:
        servers_now = sorted(json.loads(r.read())["servers"], key=lambda x: x["fingerprint"])
    exp_start = add["coin_end"] + 1; exp_shares = []
    for j, srv in enumerate(servers_now):
        exp_shares.append({"node_fp": srv["fingerprint"], "name": srv["name"], "amount": 1,
            "coin_start": exp_start + j, "coin_end": exp_start + j,
            "payment_key_fingerprint": srv["payment_key_fingerprint"]})
    exp_payload = {"distribution_version": 3, "requested_amount": 3, "issued_amount": 3,
        "unissued_remainder": 0, "active_snapshot": [x["fingerprint"] for x in servers_now],
        "shares": exp_shares, "coin_start": exp_start, "coin_end": exp_start + 2,
        "reason": "expiry test"}
    code, exp = signed_gov(0, "/governance/propose",
        {"type": "add_coins", "payload": exp_payload, "nonce": "expiry-1",
         "expires_at": int(time.time()) + 3})
    assert exp["status"] == "preparing", exp
    time.sleep(3.2)
    expired = cli(0, "prepare-share", "--proposal-id", exp["proposal_id"],
                  "--out", f"{SB}/expired-share.zip", expect_ok=False)
    assert "expired" in expired["error"] or "preparing" in expired["error"], expired
    assert not os.path.exists(f"{SB}/expired-share.zip")
    again = cli(0, "add-coins", "--amount", "3", "--start-id", str(exp_start),
                "--reason", "range reused after expiry")
    assert again["status"] == "preparing" and again["coin_start"] == exp_start, again
    print("add-coins expiry cleanup + range reuse OK")

    # Exclude node2: self-vote rejected, both others must approve.
    exclude = cli(0, "exclude", "--target", identity2["fingerprint"],
                  "--reason", "test exclusion")
    assert exclude["votes_needed"] == 2, exclude
    assert identity2["fingerprint"] not in exclude["voter_snapshot"]
    wait_mail(OPERATOR_EMAILS[0], exclude["proposal_id"])
    wait_mail(OPERATOR_EMAILS[1], exclude["proposal_id"])
    self_vote = cli(2, "vote", "--proposal-id", exclude["proposal_id"],
                    "--approve", expect_ok=False)
    assert self_vote.get("error") == "excluded_node_cannot_vote", self_vote
    vote = cli(0, "vote", "--proposal-id", exclude["proposal_id"], "--approve")
    assert vote["result"] is None, vote
    cli(1, "vote", "--proposal-id", exclude["proposal_id"], "--approve")
    result = wait_executed(1, exclude["proposal_id"])
    assert result["excluded"] == identity2["fingerprint"], result
    print("CLI exclude OK: no self-vote, both others executed")

    # Rejoin node2: no second endowment.
    rejoin = cli(2, "join", "--payment-key-file", key_files[2],
                 "--nonce", "rejoin-cli-1")
    wait_mail(OPERATOR_EMAILS[0], rejoin["proposal_id"])
    wait_mail(OPERATOR_EMAILS[1], rejoin["proposal_id"])
    vote = cli(0, "vote", "--proposal-id", rejoin["proposal_id"], "--approve")
    assert vote["result"] is None, vote
    cli(1, "vote", "--proposal-id", rejoin["proposal_id"], "--approve")
    result = wait_executed(1, rejoin["proposal_id"])
    assert result["joined"] == identity2["fingerprint"], result
    assert result["endowment"] == 0, result
    print("CLI rejoin OK: endowment 0")

    # Revoke/replace lost recovery: exempt proof = every valid coin
    # except node0's 3 add-coins share coins (known seeds). Complement
    # 3 revoked, equal replacement sealed to node0 payment key, valid
    # supply unchanged, incident cannot be reused, revoked prepare KO.
    db0 = sqlite3.connect(f"{SB}/node0/data/registry.db")
    valid_rows = db0.execute(
        "SELECT id,fingerprint FROM coins WHERE status='valid' ORDER BY id").fetchall()
    supply_before = len(valid_rows)
    share0 = share_by_node[identities[0]]
    revoked_ids = list(range(share0["coin_start"], share0["coin_end"] + 1))
    revoked_seeds = {}
    for line in all_lines:
        cid, seed = line.split("//")
        if int(cid) in revoked_ids:
            revoked_seeds[int(cid)] = seed
    assert sorted(revoked_seeds) == revoked_ids
    exempt = [{"id": cid, "fingerprint": fin}
              for cid, fin in valid_rows if cid not in revoked_ids]
    proof_path = f"{SB}/recovery-exempt-proof.json"
    with open(proof_path, "w") as f:
        json.dump({"type": "offchaincoin-recovery-exempt-proof", "version": 1,
                   "count": len(exempt), "coins": exempt}, f)
    # Wrong expected counts stop before any proposal.
    cli(0, "replace-lost", "--incident-id", "test-recovery-1",
        "--exempt-proof", proof_path, "--expected-exempt", "207",
        "--expected-revoked", "2811", "--reason", "lost wallet test",
        expect_ok=False)
    rec = cli(0, "replace-lost", "--incident-id", "test-recovery-1",
              "--exempt-proof", proof_path,
              "--expected-exempt", str(len(exempt)),
              "--expected-revoked", "3",
              "--expected-recipient-fingerprint",
              hashlib.sha256(pay_keys[0][0]).hexdigest()[:16],
              "--reason", "lost wallet test")
    assert rec["status"] == "preparing" and rec["votes_needed"] == 2, rec
    assert rec["revoked_count"] == 3 and rec["replacement_amount"] == 3, rec
    wait_mail(OPERATOR_EMAILS[0], rec["proposal_id"])
    rec_mail = mail_to(OPERATOR_EMAILS[0], rec["proposal_id"])[0]["data"]
    assert "Revoked lost coins: 3" in rec_mail, rec_mail
    assert "Valid supply unchanged" in rec_mail, rec_mail
    # Vote blocked until replacement prepared; overlap incident blocked.
    blocked = cli(0, "vote", "--proposal-id", rec["proposal_id"],
                  "--approve", expect_ok=False)
    assert blocked.get("error") == "replacement_incomplete", blocked
    cli(0, "replace-lost", "--incident-id", "test-recovery-1",
        "--exempt-proof", proof_path, "--reason", "duplicate incident",
        expect_ok=False)
    # Snapshot coins are recovery-locked: prepare of a revoked coin
    # (still valid until execution) is refused during proposal.
    def prepare_coin(base, cid, seed):
        participants = sorted(identities)
        rid = str(__import__("uuid").uuid4())
        payload = f"{cid}//{seed}//{hashlib.sha512(b'newseed').hexdigest()}"
        chash = hashlib.sha512(
            f"OCCPQ_PREPARE_V2|{rid}|{','.join(participants)}|{payload}".encode()
        ).hexdigest()
        kem = base64.b64decode(json.load(open(
            f"{SB}/node{BASES.index(base)}/data/node-identity.json"))["kem_pk"])
        boundary = "----occ-recovery-test"
        body = b""
        for name, val in [("request_id", rid),
                          ("participants", json.dumps(participants)),
                          ("canonical_hash", chash)]:
            body += (f"--{boundary}\r\nContent-Disposition: form-data; "
                     f"name=\"{name}\"\r\n\r\n{val}\r\n").encode()
        body += (f"--{boundary}\r\nContent-Disposition: form-data; "
                 f"name=\"sealed_payload\"; filename=\"sealed.bin\"\r\n\r\n").encode()
        body += seal_plaintext(pq, kem, payload.encode()) + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(
            base + "/prepare", data=body, method="POST",
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            return json.loads(e.read())
    locked = prepare_coin(BASES[0], revoked_ids[0], revoked_seeds[revoked_ids[0]])
    assert locked.get("error", "").startswith("coin_recovery_locked"), locked
    prep = cli(0, "prepare-replacement", "--proposal-id", rec["proposal_id"],
               "--out", f"{SB}/recovery-replacement.zip")
    assert prep["status"] == "open" and prep["amount"] == 3, prep
    assert os.path.getsize(f"{SB}/recovery-replacement.zip") > 3000
    vote = cli(0, "vote", "--proposal-id", rec["proposal_id"], "--approve")
    assert vote["result"] is None and vote["yes"] == 1, vote
    deadline = time.time() + 30
    while True:
        listed = cli(1, "proposals")
        if any(x["id"] == rec["proposal_id"] and x["status"] == "open"
               for x in listed["proposals"]):
            break
        assert time.time() < deadline, listed
        time.sleep(0.5)
    cli(1, "vote", "--proposal-id", rec["proposal_id"], "--approve")
    result = wait_executed(1, rec["proposal_id"])
    assert result["revoked_count"] == 3 and result["replaced_count"] == 3, result
    assert result["valid_supply_before"] == supply_before, result
    assert result["valid_supply_after"] == supply_before, result
    assert result["supply_unchanged"] is True, result
    # Replica convergence: every node revoked old, valid supply same.
    deadline = time.time() + 20
    while True:
        states = []
        for i in range(3):
            dbi = sqlite3.connect(f"{SB}/node{i}/data/registry.db")
            states.append((
                dbi.execute("SELECT COUNT(*) FROM coins WHERE status='valid'").fetchone()[0],
                dbi.execute("SELECT COUNT(*) FROM coins WHERE status='revoked' AND id IN (?,?,?)",
                            revoked_ids).fetchone()[0]))
            dbi.close()
        if all(state == (supply_before, 3) for state in states):
            break
        assert time.time() < deadline, states
        time.sleep(0.3)
    # Revoked coin prepare rejected on quorum member.
    rejected = prepare_coin(BASES[1], revoked_ids[0], revoked_seeds[revoked_ids[0]])
    assert rejected.get("error", "").startswith("coin_not_valid"), rejected
    # Replacement sealed file opens only with recipient key, 3 coins.
    package = open_sealed_file(f"{SB}/recovery-replacement.zip", pay_keys[0][1])
    assert package[:4] == b"PK\x03\x04"
    with zipfile.ZipFile(io.BytesIO(package)) as z:
        repl_lines = [l for l in z.read("coins.txt").decode().splitlines() if l]
    assert [int(l.split("//")[0]) for l in repl_lines] == list(
        range(rec["replacement_coin_start"], rec["replacement_coin_end"] + 1))
    assert open_sealed_file(f"{SB}/recovery-replacement.zip", pay_keys[1][1]) is None
    # Same incident cannot recover twice.
    cli(0, "replace-lost", "--incident-id", "test-recovery-1",
        "--exempt-proof", proof_path, "--reason", "double recovery",
        expect_ok=False)
    db0.close()
    print("CLI replace-lost recovery OK: exempt kept, 3 revoked/replaced, "
          "supply unchanged, locked+revoked prepare rejected, incident single-use")
    print("ALL GOVERNANCE CLI TESTS PASSED")
finally:
    for proc in procs:
        proc.terminate()
    for proc in procs:
        try:
            proc.communicate(timeout=5)
        except Exception:
            proc.kill()
