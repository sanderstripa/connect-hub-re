"""Verify both actual engine counters and independent stop via trusted HTTPS."""
import hashlib
import subprocess
import json
import os
from pathlib import Path
import ssl
import sys
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
assert os.geteuid()==0
phase=sys.argv[1]
assert phase in {"stop-hy2","finish","upgrade","rollback","finish-final"}
session=Path("/var/tmp/re-ci-coexist-session")
assert session.stat().st_mode&0o777==0o600
saved=json.loads(session.read_text())
origin="https://panel.fixture.invalid:18443"
context=ssl.create_default_context(cafile="/fixture/ca.crt")
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
def api(path,body=None):
    req=urllib.request.Request(origin+"/api/v1"+path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Origin":origin,"Content-Type":"application/json","Cookie":saved["cookie"]})
    with opener.open(req,timeout=65) as resp:return json.load(resp)

config=Path("/etc/connect-hub-re")
state=Path("/var/lib/connect-hub-re")
current=Path("/var/lib/connect-hub-re-recovery/current-package")
service="connect-hub-re.service"
worker="connect-hub-re-hy2.service"
proxy="connect-hub-re-https.service"
dependency=Path("/etc/systemd/system/connect-hub-re.service.d/40-hy2-worker.conf")
policy=Path("/etc/systemd/system/connect-hub-re-hy2.service.d/30-policy.conf")
unit=Path("/etc/systemd/system/connect-hub-re-hy2.service")
def version():
    return subprocess.check_output(["dpkg-query","-W","-f=${Version}","connect-hub-re"]).strip()
def pid(unit):
    return subprocess.check_output(["systemctl","show","-p","MainPID","--value",unit]).strip()
def active_db():
    for line in (config/"environment").read_text().splitlines():
        if line.startswith("CONNECT_HUB_DATABASE="):return Path(line.split("=",1)[1])
    return state/"connect-hub.sqlite"
def fingerprint():
    return [hashlib.sha256(p.read_bytes()).digest() for p in (config/"hy2/publication.json",
        config/"hy2/server.pem",config/"hy2/server.key",Path("/usr/lib/connect-hub-re/shoes"),unit,policy,dependency,
        config/"https.caddy",state/"tls/cert.pem",state/"tls/key.pem",
        Path("/etc/systemd/system/connect-hub-re.service.d/30-published-vless.conf"),
        Path("/usr/lib/connect-hub-re/xray"),Path("/usr/lib/connect-hub-re/caddy"))]
def update_to(kind, expected):
    candidate=Path("/package/fixture-coexist-"+kind+".deb")
    result=subprocess.run(["/usr/lib/connect-hub-re/update.sh","--package",str(candidate),
        "--sha256",hashlib.sha256(candidate.read_bytes()).hexdigest()],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=140)
    if result.returncode!=expected:
        raise RuntimeError(f"coexistence {kind} update returned {result.returncode}: {result.stdout[-1800:].decode(errors='replace')}")
def login():
    request=urllib.request.Request(origin+"/api/v1/auth/login",
        data=json.dumps({"username":saved["username"],"password":saved["password"]}).encode(),
        headers={"Origin":origin,"Content-Type":"application/json"})
    with opener.open(request,timeout=8) as resp:
        assert json.load(resp)["username"]==saved["username"]
        saved["cookie"]=resp.headers["Set-Cookie"].split(";",1)[0]
    with session.open("w") as stream:json.dump(saved,stream)

if phase in {"upgrade","rollback"}:
    assert api("/runtime/hy2")["phase"]==api("/runtime/xray")["phase"]=="stopped"
    before=fingerprint()
    before_version=version()
    before_pointer=current.read_bytes()
    before_db=active_db()
    before_env=(config/"environment").read_bytes()
    before_pids=[pid(u) for u in (service,worker,proxy)]
    if phase=="upgrade":
        # Unexpected policy bytes must refuse without stopping any service.
        original=policy.read_bytes()
        try:
            policy.write_bytes(original+b"# unexpected fixture change\n")
            update_to("next",1)
            assert [pid(u) for u in (service,worker,proxy)]==before_pids
            assert current.read_bytes()==before_pointer and version()==before_version
        finally:policy.write_bytes(original)
        update_to("next",0)
        assert version()!=before_version and current.read_bytes()!=before_pointer
        assert active_db()!=before_db and before_db.is_file()
        assert [x for x in (config/"environment").read_bytes().splitlines() if not x.startswith(b"CONNECT_HUB_DATABASE=")]==[x for x in before_env.splitlines() if not x.startswith(b"CONNECT_HUB_DATABASE=")]
        try:api("/auth/session")
        except urllib.error.HTTPError as error:assert error.code==401
        else:raise RuntimeError("session from prior database remained valid")
        print("Trusted Debian worker update: exact policy, TLS identity, DB archive and three service lifecycle verified")
    else:
        update_to("broken",1)
        assert version()==before_version and current.read_bytes()==before_pointer
        assert active_db()==before_db and (config/"environment").read_bytes()==before_env
        print("Trusted Debian worker rollback: prior package, DB pointer and HTTPS identity restored")
    assert fingerprint()==before
    assert all(pid(u)!=b"0" for u in (service,worker,proxy))
    login()
    assert api("/runtime/xray")["phase"]==api("/runtime/hy2")["phase"]=="stopped"
    h=saved["hy2"]
    result=api(f"/connections/{h['connection_id']}/clients/{h['client_id']}/hy2-profile",
        {"server_host":"hy2.fixture.invalid","local_port":19801})
    assert result["link"]==Path("/var/tmp/re-ci-coexist-hy2-profile").read_text()
    x=saved["xray"]
    result=api("/subscriptions/published/export",{"format":"links","entries":[x]})
    assert result["data"]==Path("/var/tmp/re-ci-published-profile-vless").read_text()+"\n"
    assert api("/runtime/xray","start")["phase"]=="running"
    assert api("/runtime/hy2","start")["phase"]=="running"
    print("Trusted Debian worker lifecycle: same native profiles and fresh trusted login retained")
elif phase=="stop-hy2":
    assert api("/runtime/hy2")["phase"]=="running"
    assert api("/runtime/xray")["phase"]=="running"
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        try:
            x=api("/runtime/xray/usage")["clients"]
            h=api("/runtime/hy2/users")
        except urllib.error.HTTPError as error:
            assert error.code==409
            time.sleep(.2)
            continue
        assert len(x)==len(h)==1
        assert x[0]["connection_id"]==saved["xray"]["connection_id"] and x[0]["client_id"]==saved["xray"]["client_id"]
        assert h[0]["connection_id"]==saved["hy2"]["connection_id"] and h[0]["client_id"]==saved["hy2"]["client_id"]
        if x[0]["uplink_bytes"] and x[0]["downlink_bytes"] and h[0]["upload_bytes"] and h[0]["download_bytes"]:break
        time.sleep(.2)
    else:raise RuntimeError("distinct real per-engine bytes were not observed")
    print("Trusted Debian coexistence: independent actual client bytes, no cross-engine identity in counters")
    if b"+coexistok" not in version():
        before=[pid(u) for u in (service,worker,proxy)]
        pointer=current.read_bytes()
        update_to("next",1)
        assert [pid(u) for u in (service,worker,proxy)]==before and current.read_bytes()==pointer
        assert api("/runtime/hy2")["phase"]==api("/runtime/xray")["phase"]=="running"
        print("Trusted Debian worker update: running engines refused without service interruption")
    assert api("/runtime/hy2","stop")["phase"]=="stopped"
    assert api("/runtime/xray")["phase"]=="running"
else:
    assert api("/runtime/hy2")["phase"]=="stopped"
    assert api("/runtime/xray")["phase"]=="running"
    assert api("/runtime/xray","stop")["phase"]=="stopped"
    if phase=="finish-final":session.unlink()
    if b"+coexistok" not in version():
        print("Trusted Debian coexistence: stopping the worker left Xray available for a further independent client")
    else:
        print("Trusted Debian worker lifecycle: repeated real native traffic and manual engine shutdown verified")
