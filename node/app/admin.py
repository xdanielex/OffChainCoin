#!/usr/bin/env python3
"""Admin CLI (run on VPS): issue/register coins, status.
Usage: OCC_ADMIN_TOKEN=... python3 admin.py issue START_ID COUNT [OUTFILE]
       OCC_ADMIN_TOKEN=... python3 admin.py register ID SEED_HEX64
       python3 admin.py status
With OUTFILE, `issue` writes the coins.txt issuance file (id//seed per
line, importable in the app as pending) and prints only the count, so
seeds do not land in terminal logs. The file is bearer value: move it
to the phone over a private channel and delete extra copies."""
import json, os, sys, urllib.request
BASE=os.environ.get("OCC_BASE","http://127.0.0.1:8790")
def call(path,obj=None):
    req=urllib.request.Request(BASE+path,data=json.dumps(obj).encode() if obj else None,
        headers={"Content-Type":"application/json","X-Admin-Token":os.environ.get("OCC_ADMIN_TOKEN","")})
    return urllib.request.urlopen(req).read().decode()
if __name__=="__main__":
    cmd=sys.argv[1] if len(sys.argv)>1 else "status"
    if cmd=="issue":
        resp=json.loads(call("/admin/issue",{"start_id":int(sys.argv[2]),"count":int(sys.argv[3])}))
        coins=resp.get("coins") or []
        if len(sys.argv)>4:
            out=sys.argv[4]
            with open(out,"w") as f:
                for c in coins: f.write(f"{c['id']}//{c['seed']}\n")
            os.chmod(out,0o600)
            print(f"issued {len(coins)} coins -> {out} (bearer file, keep private)")
        else:
            print(json.dumps(resp))
    elif cmd=="register": print(call("/admin/register",{"coins":[{"id":int(sys.argv[2]),"seed":sys.argv[3]}]}))
    elif cmd=="status": print(call("/health")); print(call("/servers"))
    else: raise SystemExit(__doc__)
