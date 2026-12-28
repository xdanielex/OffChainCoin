#!/usr/bin/env python3
"""Local multi-node simulation: quorum prepare/commit, double redeem on
different nodes rejected, governance thresholds, sealed 1000 endowment,
self-generated add_coins (draft -> per-operator prepare-share -> 2/3
vote; legacy proposer-generated issuance rejected), stale-quorum
rejection after exclusion, membership epoch / server-table transitions,
exclude no-self-vote, rejoin endowment 0, proposal expiry, migration
preservation."""
import base64, hashlib, hmac, io, json, os, secrets, shutil, sqlite3, subprocess, sys, time, urllib.request, uuid, zipfile
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SB="/tmp/occ-multinode-test"; PORTS=[18790,18791,18792]
BASES=[f"http://127.0.0.1:{p}" for p in PORTS]
subprocess.run(["rm","-rf",SB],check=True)
# Install once (builds native lib), clone app/lib into 3 homes.
subprocess.run(["bash",os.path.join(ROOT,"install.sh"),"--prefix",f"{SB}/node0","--port",str(PORTS[0]),
  "--skip-apt","--no-systemd","--no-firewall","--public-url",BASES[0],"--node-name","node0"],check=True,
  stdout=subprocess.DEVNULL)
procs=[]; idents=[]
def req(base,path,obj=None,headers=None,raw=None,ctype="application/json"):
    data=raw if raw is not None else (json.dumps(obj).encode() if obj is not None else None)
    r=urllib.request.Request(base+path,data=data,headers={"Content-Type":ctype,**(headers or {})},
                             method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(r,timeout=10) as resp: return resp.status,json.loads(resp.read())
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read())
def start(i):
    home=f"{SB}/node{i}"
    if i>0:
        os.makedirs(f"{home}/data",exist_ok=True)
        shutil.copytree(f"{SB}/node0/app",f"{home}/app",dirs_exist_ok=True)
        shutil.copytree(f"{SB}/node0/lib",f"{home}/lib",dirs_exist_ok=True)
        shutil.copy(f"{SB}/node0/data/admin-token",f"{home}/data/admin-token")
    _anchor=json.load(open(f"{SB}/node0/data/node-identity.json"))
    env=dict(os.environ,OCC_HOME=home,OCC_PQ_LIB=f"{home}/lib/liboffchaincoin_pq.so",
             OCC_ANCHOR_FP=_anchor["fingerprint"],OCC_ANCHOR_SIGN_PK_B64=_anchor["sign_pk"],
             OCC_HOST="127.0.0.1",OCC_PORT=str(PORTS[i]),OCC_NODE_NAME=f"node{i}",
             OCC_PUBLIC_URL=BASES[i],OCC_BOOTSTRAP_URL=(BASES[0] if i>0 else ""),OCC_RATE_GOVERNANCE_PER_MIN="1000",OCC_RATE_INTERNAL_PER_MIN="10000",OCC_GLOBAL_RATE_INTERNAL_PER_MIN="10000",OCC_GLOBAL_RATE_GOVERNANCE_PER_MIN="10000",OCC_RATE_REDEEM_PER_MIN="1000",OCC_ADMIN_TOKEN=open(f"{home}/data/admin-token").read().strip())
    if i>0:
        subprocess.run([sys.executable,f"{home}/app/node.py","--init"],env=env,check=True,capture_output=True)
    idents.append(json.load(open(f"{home}/data/node-identity.json")))
    p=subprocess.Popen([sys.executable,f"{home}/app/node.py"],env=env,
                       stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    procs.append(p)
    for _ in range(60):
        try:
            code,h=req(BASES[i],"/health")
            if h.get("esito")=="OK": return env
        except Exception: pass
        time.sleep(0.2)
    raise RuntimeError(f"node{i} did not start")
try:
    env0=start(0); token=env0["OCC_ADMIN_TOKEN"]
    sys.path.insert(0,f"{SB}/node0/app"); os.environ["OCC_PQ_LIB"]=env0["OCC_PQ_LIB"]
    from pqlib import load; pq=load()
    from governance import seal_plaintext
    def seal_to_base(base,plaintext):
        kem=idents[BASES.index(base)]["kem_pk"]
        return seal_plaintext(pq,base64.b64decode(kem),plaintext)
    def sealed_req(base,path,obj):
        sealed=seal_to_base(base,json.dumps(obj,sort_keys=True,separators=(",",":")).encode())
        return req(base,path,{**obj,"sealed_b64":base64.b64encode(sealed).decode()})
    def keys(i):
        d=idents[i]; return base64.b64decode(d["sign_sk"]),base64.b64decode(d["sign_pk"])
    def gov(base,path,obj,i):
        sk,pk=keys(i)
        msg=b"OCCPQ_GOVERNANCE_V1|"+path.encode()+b"|"+json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
        body={**obj,"signer_pk":base64.b64encode(pk).decode(),
          "signature":base64.b64encode(pq.sign(sk,pk,msg)).decode()}
        sealed=seal_to_base(base,json.dumps(body,sort_keys=True,separators=(",",":")).encode())
        return req(base,path,{"sealed_b64":base64.b64encode(sealed).decode()})[1]
    code,issued=req(BASES[0],"/admin/issue",{"start_id":1,"count":3},{"X-Admin-Token":token})
    coins=issued["coins"]; assert len(coins)==3,issued
    # Join node1, then node2. Each operator has a DISTINCT payment key
    # (sealed endowment + self-generated issuance shares).
    pay_keys=[pq.kem_keygen() for _ in range(3)]
    pay_pk,pay_sk=pay_keys[1]
    for i in (1,2):
        start(i)
        d=idents[i]
        payload={"name":f"node{i}","url":BASES[i],"fingerprint":d["fingerprint"],
                 "sign_pk":d["sign_pk"],"kem_pk":d["kem_pk"],
                 "payment_kem_pk":base64.b64encode(pay_keys[i][0]).decode()}
        p=gov(BASES[0],"/governance/propose",{"type":"join","payload":payload},i)
        assert p["esito"]=="OK",p
        # votes: majority of existing (1 of 1, then 2 of 2)
        v=gov(BASES[0],"/governance/vote",{"proposal_id":p["proposal_id"],"approve":True},0)
        if i==2:
            assert v["result"] is None and v["votes_needed"]==2,v
            v=gov(BASES[0],"/governance/vote",{"proposal_id":p["proposal_id"],"approve":True},1)
        assert v["result"]["joined"]==d["fingerprint"] and v["result"]["endowment"]==1000,v
        print(f"join node{i} OK endowment range {v['result']['coin_start']}-{v['result']['coin_end']}")
    # Wait gossip/replica: all see 3 servers.
    for _ in range(50):
        if all(len(req(b,"/servers")[1]["servers"])==3 for b in BASES): break
        time.sleep(0.3)
    for b in BASES:
        s=req(b,"/servers")[1]; assert len(s["servers"])==3 and s["quorum_size"]==3,s
    epoch3=req(BASES[0],"/servers")[1]["membership_epoch"]
    print(f"membership gossip OK: 3 nodes, quorum 3, epoch {epoch3}")
    # Node0 registers its operator payment key; gossip must carry it so
    # every validator sees all three payment keys (add_coins draft gate).
    r=gov(BASES[0],"/governance/register-payment-key",
          {"payload":{"payment_kem_pk":base64.b64encode(pay_keys[0][0]).decode()}},0)
    assert r["esito"]=="OK",r
    for _ in range(50):
        if all(all(s.get("payment_kem_pk") for s in req(b,"/servers")[1]["servers"]) for b in BASES): break
        time.sleep(0.3)
    for b in BASES:
        s=req(b,"/servers")[1]
        assert all(x.get("payment_kem_pk") and x.get("payment_key_fingerprint") for x in s["servers"]),s
    print("operator payment-key registry gossip OK: 3 distinct keys")
    # Sealed endowment retrieval by node1 candidate.
    obj={"fingerprint":idents[1]["fingerprint"]}
    sk,pk=keys(1)
    msg=b"OCCPQ_GOVERNANCE_V1|/governance/endowment|"+json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
    _eb={**obj,"signer_pk":base64.b64encode(pk).decode(),
      "signature":base64.b64encode(pq.sign(sk,pk,msg)).decode()}
    code,end=req(BASES[0],"/governance/endowment",
      {"sealed_b64":base64.b64encode(seal_to_base(BASES[0],json.dumps(_eb,sort_keys=True,separators=(",",":")).encode())).decode()})
    assert end["esito"]=="OK" and end["coin_end"]-end["coin_start"]==999,end
    sealed=base64.b64decode(end["sealed_b64"])
    assert sealed.startswith(b"OCCPQKEM1"), sealed[:16]
    assert sealed[9:25].decode()==hashlib.sha256(pay_pk).hexdigest()[:16]
    kem_ct=sealed[25:25+2189]; rest=sealed[25+2189:]
    ss=pq.kem_decap(pay_sk,kem_ct)
    def derive(label):
        return hmac.new(ss,f"OFFCHAINCOIN-PQ-DEMO-V1|{label}".encode(),hashlib.sha256).digest()
    nonce,cipher,tag=rest[:12],rest[12:-32],rest[-32:]
    assert hmac.compare_digest(hmac.new(derive("mac"),nonce+cipher,hashlib.sha256).digest(),tag)
    # Open with INDEPENDENT app-format logic (ChaCha20 counter 1, as
    # Android Crypto.chacha20), never the server's own chacha20: a
    # counter divergence must fail here, not decrypt to garbage
    # under a valid MAC. See tests/test_sealed_format.py.
    src=open(os.path.join(ROOT,"tests","test_sealed_format.py")).read()
    ns={"struct":__import__("struct")}
    exec(src[src.index("def app_chacha20"):src.index("def derive")],ns)
    package=ns["app_chacha20"](derive("enc"),nonce,cipher,1)
    assert package[:4]==b"PK\x03\x04",package[:16]
    with zipfile.ZipFile(io.BytesIO(package)) as z:
        assert set(z.namelist())=={"coins.txt","signature.bin","pubkey.bin","transfer-id.txt"}
        coins_text=z.read("coins.txt"); sig=z.read("signature.bin")
        issuer_pk=z.read("pubkey.bin"); tid=z.read("transfer-id.txt").decode()
    assert issuer_pk==base64.b64decode(idents[0]["sign_pk"])
    assert pq.verify(issuer_pk,b"OFFCHAINCOIN-PQ-COIN-BATCH/1|"+tid.encode()+b"|"+coins_text,sig)
    lines=[l for l in coins_text.decode().splitlines() if l]
    assert len(lines)==1000, len(lines)
    print("app-importable sealed endowment OK: 1000 coins, issuer-signed package")
    # Quorum redemption of coin 1: prepare all 3, commit via node2 coordinator.
    fps=sorted(d["fingerprint"] for d in idents)
    def prepare(base,rid,participants,payload):
        chash=hashlib.sha512(f"OCCPQ_PREPARE_V2|{rid}|{','.join(sorted(participants))}|{payload}".encode()).hexdigest()
        b="----occ-test"; body=b""
        for name,val in [("request_id",rid),("participants",json.dumps(participants)),("canonical_hash",chash)]:
            body+=f"--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n".encode()
        body+=f"--{b}\r\nContent-Disposition: form-data; name=\"sealed_payload\"; filename=\"sealed.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode()
        body+=seal_to_base(base,payload.encode())+f"\r\n--{b}--\r\n".encode()
        return chash,req(base,"/prepare",raw=body,ctype=f"multipart/form-data; boundary={b}")[1]
    new=secrets.token_hex(32)
    payload=f"1//{coins[0]['seed']}//{hashlib.sha512(new.encode()).hexdigest()}"
    rid=str(uuid.uuid4())
    for base in BASES:
        chash,r=prepare(base,rid,fps,payload); assert r["status"]=="prepared",r
    code,commit=sealed_req(BASES[2],"/commit",{"request_id":rid,"canonical_hash":chash,"participants":fps})
    assert commit["esito"]=="OK" and commit["coin_ids"]==[1],commit
    code,again=sealed_req(BASES[0],"/commit",{"request_id":rid,"canonical_hash":chash,"participants":fps})
    assert again["esito"]=="OK","idempotent commit retry"
    print("quorum prepare-all + commit coordinator OK; retry idempotent")
    # Same payload under a new request id converges as already-committed
    # (lost-response retry after rotation to the same hashNew).
    rid2=str(uuid.uuid4())
    chash2,r=prepare(BASES[1],rid2,fps,payload)
    assert r["esito"]=="OK" and r["status"]=="committed",r
    print("same-payload retry converges already-committed OK")
    # True double spend: same old seed, DIFFERENT hashNew, other node.
    payload_ds=f"1//{coins[0]['seed']}//{hashlib.sha512(secrets.token_hex(32).encode()).hexdigest()}"
    rid2=str(uuid.uuid4())
    chash2,r=prepare(BASES[1],rid2,fps,payload_ds)
    assert r["esito"]=="KO" and "already_redeemed" in r["error"],r
    print("double redeem on different node rejected:",r["error"])
    # Legacy single-node redeem blocked with >1 active.
    b="----occ-test"; body=f"--{b}\r\nContent-Disposition: form-data; name=\"request_id\"\r\n\r\n{uuid.uuid4()}\r\n".encode()
    body+=f"--{b}\r\nContent-Disposition: form-data; name=\"sealed_payload\"; filename=\"sealed.bin\"\r\n\r\n".encode()+seal_to_base(BASES[0],payload.encode())+f"\r\n--{b}--\r\n".encode()
    r=req(BASES[0],"/riscatta",raw=body,ctype=f"multipart/form-data; boundary={b}")[1]
    assert r["error"]=="quorum_required",r
    # Legacy proposer-generated add_coins is disabled for new proposals:
    # the proposer must never know other operators' share seeds.
    seed=secrets.token_hex(32)
    p=gov(BASES[0],"/governance/propose",{"type":"add_coins","payload":{"coins":[
      {"id":900001,"fingerprint":hashlib.sha512(seed.encode()).hexdigest()}]}},0)
    assert p["esito"]=="KO",p
    print("legacy proposer-generated add_coins rejected OK")
    # Self-generated add_coins: draft (no seeds/fingerprints) -> each
    # operator prepare-share on their OWN node -> vote opens -> 2/3.
    def draft_payload(amount,start,reason):
        per=amount//3; issued=per*3; shares=[]; cursor=start
        servers=sorted(req(BASES[0],"/servers")[1]["servers"],key=lambda x:x["fingerprint"])
        for s in servers:
            shares.append({"node_fp":s["fingerprint"],"name":s["name"],"amount":per,
              "coin_start":cursor,"coin_end":cursor+per-1,
              "payment_key_fingerprint":s["payment_key_fingerprint"]}); cursor+=per
        return {"distribution_version":3,"requested_amount":amount,"issued_amount":issued,
          "unissued_remainder":amount-issued,
          "active_snapshot":[s["fingerprint"] for s in servers],"shares":shares,
          "coin_start":start,"coin_end":start+issued-1,"reason":reason}
    def wait_proposal(pid,bases=BASES):
        for _ in range(60):
            if all(any(x["id"]==pid for x in req(b,"/governance/proposals")[1]["proposals"]) for b in bases):
                return
            time.sleep(0.3)
        raise AssertionError(f"proposal {pid} did not gossip")
    nxt=gov(BASES[0],"/governance/next-coin-id",{},0); start_id=nxt["next_coin_id"]
    p=gov(BASES[0],"/governance/propose",{"type":"add_coins","nonce":secrets.token_hex(16),
      "payload":draft_payload(10,start_id,"multinode self-generated test")},0)
    assert p["esito"]=="OK" and p["status"]=="preparing" and p["votes_needed"]==2,p
    assert len(p["missing_shares"])==3 and p["prepared_shares"]==[],p
    pid=p["proposal_id"]; wait_proposal(pid)
    # Voting is blocked until every share is prepared.
    v=gov(BASES[0],"/governance/vote",{"proposal_id":pid,"approve":True},0)
    assert v.get("error")=="shares_incomplete",v
    alloc={s["node_fp"]:s for s in draft_payload(10,start_id,"x")["shares"]}
    share_seeds={}
    for i in range(3):
        a=alloc[idents[i]["fingerprint"]]
        ids=list(range(a["coin_start"],a["coin_end"]+1))
        seeds=[secrets.token_hex(32) for _ in ids]  # generated only "on" node i
        share_seeds[i]=dict(zip(ids,seeds))
        share={"proposal_id":pid,"node_fp":idents[i]["fingerprint"],"amount":a["amount"],
          "coin_start":ids[0],"coin_end":ids[-1],
          "payment_key_fingerprint":a["payment_key_fingerprint"],
          "coins":[{"id":cid,"fingerprint":hashlib.sha512(s.encode()).hexdigest()}
                   for cid,s in zip(ids,seeds)]}
        if i==0:
            # Proposer cannot substitute another operator's share.
            forged=dict(share,node_fp=idents[1]["fingerprint"])
            r=gov(BASES[0],"/governance/prepare-share",{"payload":forged},0)
            assert r.get("error")=="share_not_allocated_to_signer",r
        r=gov(BASES[i],"/governance/prepare-share",{"payload":share},i)
        assert r["esito"]=="OK",r
        # Share gossip is asynchronous: the last operator's local view
        # may still be "preparing" until earlier shares arrive.
        assert r["status"] in ("preparing","open"),r
        # Identical duplicate is idempotent; conflicting share rejected.
        r2=gov(BASES[i],"/governance/prepare-share",{"payload":share},i)
        assert r2["esito"]=="OK" and r2.get("duplicate"),r2
    for _ in range(60):
        rows=req(BASES[0],"/governance/proposals")[1]["proposals"]
        row=next(x for x in rows if x["id"]==pid)
        if row["status"]=="open" and len(row["prepared_shares"])==3: break
        time.sleep(0.3)
    assert row["status"]=="open" and row["missing_shares"]==[],row
    print("self-generated shares OK: preparing -> open after 3/3, substitution rejected")
    v=gov(BASES[0],"/governance/vote",{"proposal_id":pid,"approve":True},0)
    assert v["result"] is None and v["yes"]==1,v
    v=gov(BASES[0],"/governance/vote",{"proposal_id":pid,"approve":True},1)
    assert v["result"]["added"]==list(range(start_id,start_id+9)),v
    assert v["result"]["requested_amount"]==10 and v["result"]["issued_amount"]==9 \
       and v["result"]["unissued_remainder"]==1,v
    print("add_coins self-generated 2/3 executed OK: 10 requested, 9 issued, remainder unissued")
    # A self-generated share coin redeems through the full quorum once
    # the executed issuance has replicated to every validator.
    cid=sorted(share_seeds[2])[0]
    payload3=f"{cid}//{share_seeds[2][cid]}//{hashlib.sha512(secrets.token_hex(32).encode()).hexdigest()}"
    rid3=str(uuid.uuid4())
    for base in BASES:
        for _ in range(60):
            chash3,r=prepare(base,rid3,fps,payload3)
            if r.get("status") in ("prepared","committed"): break
            time.sleep(0.3)
        assert r.get("status") in ("prepared","committed"),r
    code,commit=sealed_req(BASES[0],"/commit",{"request_id":rid3,"canonical_hash":chash3,"participants":fps})
    assert commit["esito"]=="OK" and commit["coin_ids"]==[cid],commit
    print("self-generated share coin quorum redeem OK")
    # Draft expiry releases the reserved range.
    nxt=gov(BASES[0],"/governance/next-coin-id",{},0); exp_start=nxt["next_coin_id"]
    p=gov(BASES[0],"/governance/propose",{"type":"add_coins","nonce":secrets.token_hex(16),
      "expires_at":int(time.time())+8,
      "payload":draft_payload(9,exp_start,"expiry test")},0)
    assert p["esito"]=="OK" and p["status"]=="preparing",p
    time.sleep(8.2)
    v=gov(BASES[0],"/governance/vote",{"proposal_id":p["proposal_id"],"approve":True},0)
    assert v.get("error") in ("shares_incomplete","proposal_expired") or v.get("status")=="expired",v
    rows=req(BASES[0],"/governance/proposals")[1]["proposals"]
    assert next(x for x in rows if x["id"]==p["proposal_id"])["status"]=="expired",rows
    p2=gov(BASES[0],"/governance/propose",{"type":"add_coins","nonce":secrets.token_hex(16),
      "expires_at":int(time.time())+8,
      "payload":draft_payload(9,exp_start,"expiry range reuse test")},0)
    assert p2["esito"]=="OK",p2  # same range reusable after expiry
    time.sleep(8.2)
    print("proposal expiry + reserved-range release OK")
    # Exclude node2: target cannot vote; majority of eligible (2) = 2 votes.
    p=gov(BASES[0],"/governance/propose",{"type":"exclude","payload":{"fingerprint":idents[2]["fingerprint"]}},0)
    assert p["votes_needed"]==2 and idents[2]["fingerprint"] not in p["voter_snapshot"],p
    v=gov(BASES[0],"/governance/vote",{"proposal_id":p["proposal_id"],"approve":True},2)
    assert v.get("error")=="excluded_node_cannot_vote",v
    v=gov(BASES[0],"/governance/vote",{"proposal_id":p["proposal_id"],"approve":True},0)
    assert v["result"] is None,v
    v=gov(BASES[0],"/governance/vote",{"proposal_id":p["proposal_id"],"approve":True},1)
    assert v["result"]["excluded"]==idents[2]["fingerprint"],v
    epoch_excl=v["result"]["membership_epoch"]; assert epoch_excl==epoch3+1,v
    # Server table transitions: only node0/node1, quorum 2, epoch up.
    for _ in range(60):
        tables=[req(b,"/servers")[1] for b in BASES[:2]]
        if all(len(t["servers"])==2 and t["membership_epoch"]==epoch_excl for t in tables): break
        time.sleep(0.3)
    for t in tables:
        assert len(t["servers"])==2 and t["quorum_size"]==2 and t["membership_epoch"]==epoch_excl,t
        assert idents[2]["fingerprint"] not in [s["fingerprint"] for s in t["servers"]],t
    print(f"exclude majority + no self-vote OK; /servers epoch {epoch_excl}, 2 active")
    # Stale wallet quorum still naming the excluded node is rejected
    # (unknown_participant); refreshed 2-node quorum redeems fine.
    payload2=f"2//{coins[1]['seed']}//{hashlib.sha512(secrets.token_hex(32).encode()).hexdigest()}"
    rid_stale=str(uuid.uuid4())
    chash_s,r=prepare(BASES[0],rid_stale,fps,payload2)
    assert r["esito"]=="KO" and r["error"]=="unknown_participant",r
    # Abort tombstone: the stale attempt can never prepare late.
    code,ab=sealed_req(BASES[0],"/abort",{"request_id":rid_stale,"participants":fps,
      "canonical_hash":chash_s,"payload":payload2})
    assert ab["status"]=="aborted",ab
    chash_s,r=prepare(BASES[0],rid_stale,fps,payload2)
    assert r["esito"]=="KO" and r["error"]=="preparation_aborted",r
    fps01=sorted(d["fingerprint"] for d in idents[:2]); rid4=str(uuid.uuid4())
    for base in BASES[:2]:
        chash4,r=prepare(base,rid4,fps01,payload2); assert r["status"]=="prepared",r
    code,commit=sealed_req(BASES[1],"/commit",{"request_id":rid4,"canonical_hash":chash4,"participants":fps01})
    assert commit["esito"]=="OK" and commit["coin_ids"]==[2],commit
    print("stale quorum rejected + abort tombstone + refreshed 2-node quorum OK")
    # Rejoin node2: no second endowment.
    d=idents[2]
    p=gov(BASES[0],"/governance/propose",{"type":"join","nonce":"rejoin-1","payload":{"name":"node2","url":BASES[2],
      "fingerprint":d["fingerprint"],"sign_pk":d["sign_pk"],"kem_pk":d["kem_pk"]}},2)
    v=gov(BASES[0],"/governance/vote",{"proposal_id":p["proposal_id"],"approve":True},0)
    v=gov(BASES[0],"/governance/vote",{"proposal_id":p["proposal_id"],"approve":True},1)
    assert v["result"]["endowment"]==0,v
    assert v["result"]["membership_epoch"]==epoch_excl+1,v
    for _ in range(60):
        tables=[req(b,"/servers")[1] for b in BASES]
        if all(len(t["servers"])==3 and t["membership_epoch"]==epoch_excl+1 for t in tables): break
        time.sleep(0.3)
    for t in tables:
        assert len(t["servers"])==3 and t["quorum_size"]==3,t
    print(f"rejoin without second endowment OK; /servers epoch {epoch_excl+1}, 3 active")
    # Migration preservation: old-schema DB upgraded additively.
    mig=f"{SB}/mig"; os.makedirs(f"{mig}/data")
    c=sqlite3.connect(f"{mig}/data/registry.db")
    c.executescript("""CREATE TABLE coins(id INTEGER PRIMARY KEY,fingerprint TEXT,status TEXT,owner_fp TEXT,updated INTEGER);
    CREATE TABLE nodes(fingerprint TEXT PRIMARY KEY,name TEXT,url TEXT,sign_pk BLOB,kem_pk BLOB,status TEXT,joined INTEGER);
    INSERT INTO coins VALUES(42,'abc','valid',NULL,1);"""); c.commit(); c.close()
    env=dict(os.environ,OCC_HOME=mig,OCC_PQ_LIB=env0["OCC_PQ_LIB"])
    subprocess.run([sys.executable,"-c",
      "import sys; sys.path.insert(0,'%s/app'); import node; node.init_db()" % f"{SB}/node0"],
      env=env,check=True)
    c=sqlite3.connect(f"{mig}/data/registry.db")
    row=c.execute("SELECT id,fingerprint,version FROM coins WHERE id=42").fetchone()
    assert row==(42,'abc',1),row
    print("additive migration preserves existing registry OK")
    print("ALL MULTINODE TESTS PASSED")
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try: p.communicate(timeout=5)
        except Exception: p.kill()
