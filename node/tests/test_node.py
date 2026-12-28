#!/usr/bin/env python3
"""Local end-to-end test: installer in sandbox -> node -> client simulation.
pending->valid redemption, idempotent replay, double redemption rejected,
governance join/add_coins/exclude with signed votes."""
import hashlib, io, json, os, secrets, subprocess, sys, time, urllib.request, uuid, zipfile, base64
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SB="/tmp/occ-node0-test"; PORT=18790; BASE=f"http://127.0.0.1:{PORT}"
subprocess.run(["rm","-rf",SB],check=True)
subprocess.run(["bash",os.path.join(ROOT,"install.sh"),"--prefix",SB,"--port",str(PORT),
                "--skip-apt","--no-systemd","--no-firewall","--public-url",BASE],check=True)
env=dict(os.environ)
for line in open(f"{SB}/node.env"):
    k,v=line.strip().split("=",1); env[k]=v
proc=subprocess.Popen([sys.executable,f"{SB}/app/node.py"],env=env,
                      stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
def req(path,obj=None,headers=None,raw=None,ctype="application/json"):
    data=raw if raw is not None else (json.dumps(obj).encode() if obj is not None else None)
    r=urllib.request.Request(BASE+path,data=data,headers={"Content-Type":ctype,**(headers or {})},
                             method="POST" if data is not None else "GET")
    with urllib.request.urlopen(r,timeout=10) as resp: return json.loads(resp.read())
try:
    for _ in range(50):
        try: health=req("/health"); break
        except Exception: time.sleep(0.2)
    assert health["esito"]=="OK", health
    servers=req("/servers"); assert len(servers["servers"])==1
    hs=req("/handshake",{}); assert hs["esito"]=="OK" and hs["signature"]
    token=open(f"{SB}/data/admin-token").read().strip()
    issued=req("/admin/issue",{"start_id":1000,"count":3},{"X-Admin-Token":token})
    coins=issued["coins"]; assert len(coins)==3
    # client pending: rotate seed, hashNew=SHA512(newSeed)
    lines=[]; 
    for c in coins:
        new=secrets.token_hex(32)
        lines.append(f"{c['id']}//{c['seed']}//{hashlib.sha512(new.encode()).hexdigest()}")
    node_kem=servers["servers"][0]["kem_pk"]
    sys.path.insert(0,f"{SB}/app"); os.environ["OCC_PQ_LIB"]=env["OCC_PQ_LIB"]
    from pqlib import load as _load; _pq=_load()
    from governance import seal_plaintext as _seal
    def seal_to(kem_pk_b64,plaintext):
        return _seal(_pq,base64.b64decode(kem_pk_b64),plaintext)
    def redeem(rid,payload):
        b="----occ-test"; body=b""
        body+=f"--{b}\r\nContent-Disposition: form-data; name=\"request_id\"\r\n\r\n{rid}\r\n".encode()
        body+=f"--{b}\r\nContent-Disposition: form-data; name=\"sealed_payload\"; filename=\"sealed.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode()
        body+=seal_to(node_kem,payload.encode())+f"\r\n--{b}--\r\n".encode()
        return req("/riscatta",raw=body,ctype=f"multipart/form-data; boundary={b}")
    rid=str(uuid.uuid4()); payload="\n".join(lines)
    r1=redeem(rid,payload); assert r1["esito"]=="OK" and r1["coin_ids"]==[1000,1001,1002],r1
    r2=redeem(rid,payload); assert r2==r1, "idempotent replay"
    r3=redeem(str(uuid.uuid4()),payload)
    assert r3["esito"]=="KO" and "already_redeemed" in r3["error"],r3
    print("redemption pending->valid OK; idempotent replay OK; double redemption rejected:",r3["error"])
    # governance: use node0 identity to propose/vote add_coins, join node1, exclude node1
    sys.path.insert(0,f"{SB}/app"); os.environ["OCC_PQ_LIB"]=env["OCC_PQ_LIB"]
    from pqlib import load; pq=load()
    from governance import seal_plaintext
    def seal_to(kem_pk_b64,plaintext):
        return seal_plaintext(pq,base64.b64decode(kem_pk_b64),plaintext)
    ident=json.load(open(f"{SB}/data/node-identity.json"))
    # Signed, anchored /servers (v41): envelope verifies against the
    # signer key; unsigned, tampered, untrusted and expired tables
    # are all rejected by the node's own verifier.
    os.environ["OCC_HOME"]=SB
    import node as node_mod
    assert node_mod.anchor_trusted().keys()=={"a29372c93c6e8da15f3947a7f748cb57"}, "pinned anchor self-consistent"
    signed_servers=req("/servers")
    assert signed_servers["signer_fp"]==ident["fingerprint"] and signed_servers["core_b64"] and signed_servers["signature"]
    _trusted={ident["fingerprint"]:base64.b64decode(ident["sign_pk"])}
    _core=node_mod.verify_servers_obj(signed_servers,_trusted)
    assert _core and _core["membership_epoch"]==signed_servers["membership_epoch"], _core
    _unsigned={k:v for k,v in signed_servers.items() if k not in ("core_b64","signature","signer_fp")}
    assert node_mod.verify_servers_obj(_unsigned,_trusted) is None, "unsigned table accepted"
    assert node_mod.verify_servers_obj(signed_servers,{}) is None, "unanchored signer accepted"
    _tampered=json.loads(json.dumps(signed_servers)); _tampered["servers"][0]["url"]="https://evil.example.com"
    assert node_mod.verify_servers_obj(_tampered,_trusted) is None, "outer/core mismatch accepted"
    _expired_core=dict(_core); _expired_core["issued_at"]=int(time.time())-7200; _expired_core["expires_at"]=int(time.time())-3600
    _cb=json.dumps(_expired_core,sort_keys=True,separators=(",",":")).encode()
    _expired={**_expired_core,"core_b64":base64.b64encode(_cb).decode(),"signer_fp":ident["fingerprint"],
      "signature":base64.b64encode(pq.sign(base64.b64decode(ident["sign_sk"]),base64.b64decode(ident["sign_pk"]),b"OCCPQ_SERVERS_V1|"+_cb)).decode()}
    assert node_mod.verify_servers_obj(_expired,_trusted) is None, "expired table accepted"
    print("signed anchored /servers OK: unsigned/tampered/untrusted/expired rejected")
    ssk=base64.b64decode(ident["sign_sk"]); spk=base64.b64decode(ident["sign_pk"])
    def gov(path,obj,sk=ssk,pk=spk):
        msg=b"OCCPQ_GOVERNANCE_V1|"+path.encode()+b"|"+json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
        body={**obj,"signer_pk":base64.b64encode(pk).decode(),
              "signature":base64.b64encode(pq.sign(sk,pk,msg)).decode()}
        sealed=seal_to(ident["kem_pk"],json.dumps(body,sort_keys=True,separators=(",",":")).encode())
        return req(path,{"sealed_b64":base64.b64encode(sealed).decode()})
    def sealed_req(path,obj):
        sealed=seal_to(ident["kem_pk"],json.dumps(obj,sort_keys=True,separators=(",",":")).encode())
        return req(path,{**obj,"sealed_b64":base64.b64encode(sealed).decode()})
    # Legacy proposer-generated add_coins is disabled for new proposals.
    try:
        gov("/governance/propose",{"type":"add_coins","payload":{"coins":[
            {"id":1999,"fingerprint":hashlib.sha512(b"legacy").hexdigest()}]}})
        raise AssertionError("legacy add_coins accepted")
    except Exception as e:
        assert "400" in str(e), e
    # Self-generated share: register payment key, draft, prepare, vote.
    pay_pk,pay_sk=pq.kem_keygen()
    gov("/governance/register-payment-key",{"payload":{"payment_kem_pk":base64.b64encode(pay_pk).decode()},"nonce":"pay1"})
    self_fp=ident["fingerprint"]; pay_fp=hashlib.sha256(pay_pk).hexdigest()[:16]
    draft={"distribution_version":3,"requested_amount":1,"issued_amount":1,"unissued_remainder":0,
      "active_snapshot":[self_fp],"shares":[{"node_fp":self_fp,"name":"node0","amount":1,
      "coin_start":2000,"coin_end":2000,"payment_key_fingerprint":pay_fp}],
      "coin_start":2000,"coin_end":2000,"reason":"test"}
    p=gov("/governance/propose",{"type":"add_coins","payload":draft,"nonce":"draft1"})
    assert p["status"]=="preparing" and p["missing_shares"]==[self_fp],p
    try:
        gov("/governance/vote",{"proposal_id":p["proposal_id"],"approve":True})
        raise AssertionError("vote before share accepted")
    except Exception as e: assert "409" in str(e),e
    seed=secrets.token_hex(32)
    share={"proposal_id":p["proposal_id"],"node_fp":self_fp,"amount":1,"coin_start":2000,"coin_end":2000,
      "payment_key_fingerprint":pay_fp,"coins":[{"id":2000,"fingerprint":hashlib.sha512(seed.encode()).hexdigest()}]}
    r=gov("/governance/prepare-share",{"payload":share}); assert r["status"]=="open",r
    v=gov("/governance/vote",{"proposal_id":p["proposal_id"],"approve":True})
    assert v["result"]["added"]==[2000],v
    # Abort tombstone + already-committed convergence for stale quorum retry.
    # Prepare coin 2000 rotation, abort it, same request cannot prepare.
    newseed=secrets.token_hex(32); payload=f"2000//{seed}//{hashlib.sha512(newseed.encode()).hexdigest()}"
    def prepare_req(rid,participants,payload):
        chash=hashlib.sha512(f"OCCPQ_PREPARE_V2|{rid}|{','.join(sorted(participants))}|{payload}".encode()).hexdigest()
        b="----occ-test"; body=b""
        for name,val in [("request_id",rid),("participants",json.dumps(participants)),("canonical_hash",chash)]:
            body+=f"--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n".encode()
        body+=f"--{b}\r\nContent-Disposition: form-data; name=\"sealed_payload\"; filename=\"sealed.bin\"\r\n\r\n".encode()+seal_to(ident["kem_pk"],payload.encode())+f"\r\n--{b}--\r\n".encode()
        return chash,req("/prepare",raw=body,ctype=f"multipart/form-data; boundary={b}")
    rid=str(uuid.uuid4()); chash,prep=prepare_req(rid,[self_fp],payload); assert prep["status"]=="prepared",prep
    aborted=sealed_req("/abort",{"request_id":rid,"canonical_hash":chash,"participants":[self_fp],"payload":payload})
    assert aborted["status"]=="aborted",aborted
    chash,prep=prepare_req(rid,[self_fp],payload); assert prep["error"]=="preparation_aborted",prep
    # Fresh request after abort succeeds and commits.
    rid2=str(uuid.uuid4()); chash2,prep=prepare_req(rid2,[self_fp],payload); assert prep["status"]=="prepared",prep
    commit=sealed_req("/commit",{"request_id":rid2,"canonical_hash":chash2,"participants":[self_fp]})
    assert commit["esito"]=="OK",commit
    # Retry same payload under another request: already rotated to hashNew,
    # prepare reports committed instead of seed_mismatch deletion signal.
    rid3=str(uuid.uuid4()); chash3,prep=prepare_req(rid3,[self_fp],payload)
    assert prep["status"]=="committed",prep
    commit=sealed_req("/commit",{"request_id":rid3,"canonical_hash":chash3,"participants":[self_fp]})
    assert commit["esito"]=="OK" and commit["coin_ids"]==[2000],commit
    print("abort tombstone + already-committed convergence OK")
    # node1 candidate self-signs join, node0 votes (majority of 1)
    n1pk,n1sk=pq.sign_keygen(); kpk,ksk=pq.kem_keygen()
    fp1=hashlib.sha512(n1pk).hexdigest()[:32]
    p=gov("/governance/propose",{"type":"join","payload":{"name":"node1","url":"http://127.0.0.1:18791",
        "fingerprint":fp1,"sign_pk":base64.b64encode(n1pk).decode(),
        "kem_pk":base64.b64encode(kpk).decode()}},sk=n1sk,pk=n1pk)
    v=gov("/governance/vote",{"proposal_id":p["proposal_id"],"approve":True})
    assert v["result"]["joined"]==fp1 and len(req("/servers")["servers"])==2,v
    # exclude node1: target cannot vote; majority of eligible (node0) = 1
    p=gov("/governance/propose",{"type":"exclude","payload":{"fingerprint":fp1}})
    assert p["votes_needed"]==1,p
    v=gov("/governance/vote",{"proposal_id":p["proposal_id"],"approve":True})
    assert v["result"]["excluded"]==fp1 and len(req("/servers")["servers"])==1,v
    print("governance add_coins + join node1 + exclude node1 OK (majority votes, signed)")
    # Plaintext seed payload rejected (v38 KEM sealing required).
    b="----occ-test"; body=b""
    body+=f"--{b}\r\nContent-Disposition: form-data; name=\"request_id\"\r\n\r\n{uuid.uuid4()}\r\n".encode()
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as z: z.writestr("coins.txt",payload)
    body+=f"--{b}\r\nContent-Disposition: form-data; name=\"file_zip\"; filename=\"r.zip\"\r\n\r\n".encode()+buf.getvalue()+f"\r\n--{b}--\r\n".encode()
    try:
        req("/riscatta",raw=body,ctype=f"multipart/form-data; boundary={b}")
        raise AssertionError("plaintext payload accepted")
    except Exception as e:
        assert "400" in str(e), e
    print("plaintext seed payload rejected OK (sealed_payload_required)")
    # Negative-Verify cooldown: definitive rejection binds attestation
    # key fingerprint; next attempt cheap-rejected 429 before work.
    fake=f"999999//{secrets.token_hex(32)}//{hashlib.sha512(b'x').hexdigest()}"
    hdr={"X-OCC-Attest-Key-Fp":"cooldown-test-key"}
    rid_cd=str(uuid.uuid4())
    chash_cd=hashlib.sha512(f"OCCPQ_PREPARE_V2|{rid_cd}|{self_fp}|{fake}".encode()).hexdigest()
    def prepare_hdr(rid,payload,headers):
        ch=hashlib.sha512(f"OCCPQ_PREPARE_V2|{rid}|{self_fp}|{payload}".encode()).hexdigest()
        bb="----occ-test"; bd=b""
        for name,val in [("request_id",rid),("participants",json.dumps([self_fp])),("canonical_hash",ch)]:
            bd+=f"--{bb}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n".encode()
        bd+=f"--{bb}\r\nContent-Disposition: form-data; name=\"sealed_payload\"; filename=\"s.bin\"\r\n\r\n".encode()+seal_to(ident["kem_pk"],payload.encode())+f"\r\n--{bb}--\r\n".encode()
        return req("/prepare",headers=headers,raw=bd,ctype=f"multipart/form-data; boundary={bb}")
    r=prepare_hdr(rid_cd,fake,hdr)
    assert r["error"].startswith("unknown_coin") and r["cooldown_seconds"]==120,r
    try:
        prepare_hdr(str(uuid.uuid4()),fake,hdr)
        raise AssertionError("cooldown not enforced")
    except Exception as e:
        assert "429" in str(e), e
    print("negative Verify cooldown 120s + 429 cheap rejection OK")
    # DDoS guards: unauthenticated PQ-signing endpoint is rate limited
    # per IP (30/min default); oversized JSON body is refused unread.
    import urllib.error
    codes=[]
    for _ in range(40):
        r=urllib.request.Request(BASE+"/handshake",data=b"{}",
            headers={"Content-Type":"application/json"},method="POST")
        try:
            with urllib.request.urlopen(r,timeout=10) as resp: codes.append(resp.status)
        except urllib.error.HTTPError as e: codes.append(e.code)
    assert 200 in codes and 429 in codes, codes
    r=urllib.request.Request(BASE+"/commit",data=b"x"*2_000_001,
        headers={"Content-Type":"application/json"},method="POST")
    try:
        with urllib.request.urlopen(r,timeout=10) as resp: code=resp.status
    except urllib.error.HTTPError as e: code=e.code
    assert code==413, code
    print("rate limit 429 on handshake flood + 413 oversized body OK")
    # Idle CPU: workers must sleep, not busy-loop.
    def cpu_ticks(pid):
        f=open(f"/proc/{pid}/stat").read().split()
        return int(f[13])+int(f[14])
    t0=cpu_ticks(proc.pid); time.sleep(3); delta=cpu_ticks(proc.pid)-t0
    assert delta<50, f"idle CPU too high: {delta} ticks in 3s"
    print("idle CPU OK:",delta,"ticks in 3s")
    # Startup must listen promptly even if bootstrap is unreachable
    # (previously 10x(5s+1s)=60s before listen).
    env2=dict(env,OCC_PORT="18799",OCC_BOOTSTRAP_URL="http://127.0.0.1:9")
    proc2=subprocess.Popen([sys.executable,f"{SB}/app/node.py"],env=env2,
                           stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    try:
        started=time.time(); ok=False
        while time.time()-started<5:
            try:
                with urllib.request.urlopen("http://127.0.0.1:18799/health",timeout=1) as r:
                    ok=json.loads(r.read())["esito"]=="OK"; break
            except Exception: time.sleep(0.1)
        assert ok and time.time()-started<3, "startup blocked on bootstrap"
        print("startup with unreachable bootstrap OK in",
              round(time.time()-started,2),"s")
    finally:
        proc2.terminate()
        try: proc2.communicate(timeout=5)
        except Exception: proc2.kill()
    print("ALL TESTS PASSED")
finally:
    proc.terminate()
    try: print(proc.communicate(timeout=5)[0][-2000:])
    except Exception: proc.kill()
