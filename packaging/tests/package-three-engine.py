"""Three independent engine owners in the existing disposable trusted HTTPS guest."""
import base64
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
assert os.geteuid()==0
assert Path("/proc/1/comm").read_text().strip()=="systemd"
phase=sys.argv[1]
assert phase in {"prepare","stop-tuic","finish"}
session=Path("/var/tmp/re-ci-coexist-session")
assert session.stat().st_mode&0o777==0o600
saved=json.loads(session.read_text())
origin="https://panel.fixture.invalid:18443"
ctx=ssl.create_default_context(cafile="/fixture/ca.crt")
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
panel="connect-hub-re.service"
hy2="connect-hub-re-hy2.service"
tuic="connect-hub-re-tuic.service"
https="connect-hub-re-https.service"
worker_name="connect-hub-re-tuic"
private=Path("/etc/connect-hub-re/tuic")
env=Path("/etc/connect-hub-re/environment")
unit=Path("/etc/systemd/system/"+tuic)
dropin=Path(str(unit)+".d/30-policy.conf")
app=Path("/usr/lib/connect-hub-re")
def prop(service,field):
    return subprocess.check_output(["systemctl","show","-p",field,"--value",service],text=True).strip()
def command(*args):subprocess.run(args,check=True,stdout=subprocess.DEVNULL)
def api(path,body=None,expected=200,method=None):
    req=urllib.request.Request(origin+"/api/v1"+path,method=method,
        data=None if body is None else json.dumps(body).encode(),headers={"Origin":origin,"Content-Type":"application/json","Cookie":saved["cookie"]})
    try:
        with opener.open(req,timeout=80) as r:
            assert r.status==expected
            return json.load(r) if r.status!=204 else None
    except urllib.error.HTTPError as error:
        if error.code!=expected:raise RuntimeError(f"unexpected {path}: {error.code}, expected {expected}") from None
        return None
def record(sni,port=24444):
    return {"name":"Independent TUIC fixture","protocol":"tuic","listen":"11.78.0.2","port":port,"enabled":True,
        "settings":{"sni":sni,"congestion_control":"cubic","max_idle_time":10,"alpn":["h3"]}}
def save():
    with session.open("w") as stream:json.dump(saved,stream)
def original_profiles():
    x=saved["xray"];h=saved["hy2"]
    assert api("/subscriptions/published/export",{"format":"links","entries":[x]})["data"]==Path("/var/tmp/re-ci-published-profile-vless").read_text()+"\n"
    assert api(f"/connections/{h['connection_id']}/clients/{h['client_id']}/hy2-profile",{"server_host":"hy2.fixture.invalid","local_port":19801})["link"]==Path("/var/tmp/re-ci-coexist-hy2-profile").read_text()

def counts():
    until=time.monotonic()+30
    while time.monotonic()<until:
        try:
            x=api("/runtime/xray/usage")["clients"];h=api("/runtime/hy2/users")
            if len(x)==len(h)==1 and x[0]["uplink_bytes"] and x[0]["downlink_bytes"] and h[0]["upload_bytes"] and h[0]["download_bytes"]:
                assert x[0]["client_id"]==saved["xray"]["client_id"] and x[0]["connection_id"]==saved["xray"]["connection_id"]
                assert h[0]["client_id"]==saved["hy2"]["client_id"] and h[0]["connection_id"]==saved["hy2"]["connection_id"]
                return [x[0]["uplink_bytes"],x[0]["downlink_bytes"],h[0]["upload_bytes"],h[0]["download_bytes"]]
        except RuntimeError as err:
            if "unexpected /runtime/xray/usage: 409" not in str(err):raise
        time.sleep(.2)
    raise RuntimeError("independent engine counters did not settle")

if phase=="prepare":
    assert api("/runtime/hy2")["phase"]==api("/runtime/xray")["phase"]=="stopped"
    original_profiles()
    old_panel_drop=prop(panel,"DropInPaths")
    old_panel_policy=Path("/etc/systemd/system/connect-hub-re.service.d/30-published-vless.conf").read_bytes()
    old_hy_policy=Path("/etc/systemd/system/connect-hub-re-hy2.service.d/30-policy.conf").read_bytes()
    old_hy_pid=prop(hy2,"MainPID")
    https_files=[Path("/etc/connect-hub-re/https.caddy"),Path("/var/lib/connect-hub-re/tls/cert.pem"),Path("/var/lib/connect-hub-re/tls/key.pem")]
    old_https_hashes=[hashlib.sha256(p.read_bytes()).digest() for p in https_files]
    command("useradd","--system","--user-group","--no-create-home","--shell","/usr/sbin/nologin",worker_name)
    command("install","-d","-m","0750","-g",worker_name,str(private))
    command("install","-m","0755","/fixture/triple-tuic-server",str(app/"tuic-server"))
    command("install","-m","0640","-g",worker_name,"/fixture/triple-server.key",str(private/"server.key"))
    command("install","-m","0644","/fixture/triple-fullchain.pem",str(private/"server.pem"))
    policy=private/"publication.json"
    policy.write_text(json.dumps({"listen":"11.78.0.2:24444","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.0.5"]}))
    policy.chmod(0o644)
    command("install","-m","0644","/fixture/triple-ca.crt","/usr/local/share/ca-certificates/re-triple-tuic.crt")
    command("update-ca-certificates")
    command("install","-m","0644",str(app/tuic),str(unit))
    command("install","-d","-m","0755",str(dropin.parent))
    generated=subprocess.check_output(["runuser","-u",worker_name,"--",str(app/"connect-hub"),"check-tuic-deployment"])
    assert generated.endswith(b"IPAddressAllow=11.78.0.5/32\n")
    dropin.write_bytes(generated);dropin.chmod(0o644)
    command("systemctl","daemon-reload")
    command("systemctl","start",tuic)
    assert len({prop(panel,"ControlGroup"),prop(hy2,"ControlGroup"),prop(tuic,"ControlGroup")})==3
    assert subprocess.run(["runuser","-u","connect-hub-re","--","test","-r",str(private/"server.key")]).returncode!=0
    assert subprocess.run(["runuser","-u","connect-hub-re-hy2","--","test","-r",str(private/"server.key")]).returncode!=0
    assert subprocess.run(["runuser","-u",worker_name,"--","test","-r","/etc/connect-hub-re/hy2/server.key"]).returncode!=0
    with env.open("a") as f:f.write("CONNECT_HUB_TUIC_WORKER=true\n")
    command("systemctl","stop",https,panel)
    command("systemctl","start",panel,https)
    for _ in range(60):
        try:
            if api("/health")["storage"]=="ready":break
        except (OSError,RuntimeError):time.sleep(.25)
    else:raise RuntimeError("three-engine panel failed to restart")
    assert prop(https,"MainPID")!="0" and prop(hy2,"MainPID")==old_hy_pid
    assert [hashlib.sha256(p.read_bytes()).digest() for p in https_files]==old_https_hashes
    assert prop(panel,"DropInPaths")==old_panel_drop
    assert Path("/etc/systemd/system/connect-hub-re.service.d/30-published-vless.conf").read_bytes()==old_panel_policy
    assert Path("/etc/systemd/system/connect-hub-re-hy2.service.d/30-policy.conf").read_bytes()==old_hy_policy
    assert api("/runtime/tuic")["phase"]=="stopped"
    wrong=api("/connections",record("wrong.fixture.invalid"),201)
    api("/runtime/xray","validate",409)
    api("/network/trojan",{},409)
    api("/connections/"+wrong["id"],expected=204,method="DELETE")
    conn=api("/connections",record("tuic.fixture.invalid"),201)
    collide=api("/connections",record("tuic.fixture.invalid",24443),201)
    api("/runtime/xray","validate",409)
    api("/connections/"+collide["id"],expected=204,method="DELETE")
    saved["tuic"]=[]
    for mode in ("native","quic"):
        creds=api("/runtime/tuic/credentials",{})
        c=api(f"/connections/{conn['id']}/clients",{"name":mode,"enabled":True,"credentials":creds},201)
        selection={"connection_id":conn["id"],"client_id":c["id"]}
        saved["tuic"].append(selection)
        p=api(f"/connections/{conn['id']}/clients/{c['id']}/tuic-profile",{"server_host":"tuic.fixture.invalid","local_port":19801,"udp_relay_mode":mode})
        fd=os.open("/var/tmp/re-ci-triple-tuic-"+mode,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as stream:json.dump(p,stream)
    # Exact ownership also gates the transactional seed; remove the new fixture entry before running.
    extra=api("/network/trojan",{},201)
    api("/connections/"+extra["connection_id"],expected=204,method="DELETE")
    original_profiles()
    assert [r["selection"] for r in api("/subscriptions/published/clients")["clients"]]==[saved["xray"]]
    for selection in [saved["hy2"],*saved["tuic"]]:
        api("/subscriptions/published/export",{"format":"links","entries":[selection]},404)
        api("/subscriptions/saved",{"name":"ineligible fixture","entries":[selection]},404)
    group=api("/subscriptions/saved",{"name":"three-engine private test","entries":[saved["xray"]]},201)
    group_path="/subscriptions/saved/"+group["id"]
    expected=Path("/var/tmp/re-ci-published-profile-vless").read_text()+"\n"
    assert api(group_path+"/export",{"format":"links"})["data"]==expected
    grant=api(group_path+"/access",{"lifetime_seconds":600})
    assert grant["endpoint"]==origin+"/api/v1/subscriptions/fetch"
    assert grant["import_url"]==origin+"/api/v1/subscriptions/import?access="+grant["token"]
    def fetch_capability(url,headers,allowed):
        try:
            with opener.open(urllib.request.Request(url,headers=headers),timeout=10) as response:
                assert allowed and response.status==200
                assert base64.b64decode(response.read()).decode()==expected
        except urllib.error.HTTPError as error:
            assert not allowed and error.code==401
    fetch_capability(grant["endpoint"],{"Authorization":"Bearer "+grant["token"]},True)
    fetch_capability(grant["import_url"],{},True)
    api(group_path+"/access",expected=204,method="DELETE")
    fetch_capability(grant["endpoint"],{"Authorization":"Bearer "+grant["token"]},False)
    fetch_capability(grant["import_url"],{},False)
    api(group_path,expected=204,method="DELETE")
    command("journalctl","--sync")
    logs=subprocess.check_output(["journalctl","-u",panel,"-u",https,"--no-pager"])
    assert grant["token"].encode() not in logs
    print("Trusted Debian triple coexistence: private saved group, bearer and URL expose only the selected Xray profile")
    # Until a combined four-service upgrade exists, refuse it before stopping anything.
    before_pids=[prop(s,"MainPID") for s in (panel,hy2,tuic,https)]
    before_env=env.read_bytes()
    pointer=Path("/var/lib/connect-hub-re-recovery/current-package")
    old_pointer=pointer.read_bytes()
    candidate=Path("/package/fixture-coexist-broken.deb")
    result=subprocess.run([str(app/"update.sh"),"--package",str(candidate),"--sha256",hashlib.sha256(candidate.read_bytes()).hexdigest()],capture_output=True,timeout=140)
    assert result.returncode==1 and [prop(s,"MainPID") for s in (panel,hy2,tuic,https)]==before_pids
    assert env.read_bytes()==before_env and pointer.read_bytes()==old_pointer
    for engine in ("xray","hy2","tuic"):assert api("/runtime/"+engine,"start")["phase"]=="running"
    save()
    print("Trusted Debian triple coexistence: exact ownership, invalid SNI and collision rejected; seed and exports remain partitioned")
elif phase=="stop-tuic":
    assert all(api("/runtime/"+e)["phase"]=="running" for e in ("xray","hy2","tuic"))
    saved["other_bytes"]=counts()
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        rows=api("/runtime/tuic/users")
        assert len(rows)==2 and {r["client_id"] for r in rows}=={s["client_id"] for s in saved["tuic"]}
        if all(r["upload_bytes"] and r["download_bytes"] for r in rows):break
        time.sleep(.2)
    else:raise RuntimeError("separate TUIC traffic not observed")
    assert api("/runtime/tuic","stop")["phase"]=="stopped"
    assert all(api("/runtime/"+e)["phase"]=="running" for e in ("xray","hy2"))
    save()
    print("Trusted Debian triple coexistence: distinct real counters; stopping TUIC retained both other running engines")
else:
    assert api("/runtime/tuic")["phase"]=="stopped"
    assert all(api("/runtime/"+e)["phase"]=="running" for e in ("xray","hy2"))
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        if all(new>old for new,old in zip(counts(),saved["other_bytes"])):break
        time.sleep(.2)
    else:raise RuntimeError("other engines did not report new traffic after TUIC shutdown")
    for e in ("hy2","xray"):assert api("/runtime/"+e,"stop")["phase"]=="stopped"
    session.unlink()
    print("Trusted Debian triple coexistence: both remaining engines relayed further real traffic and stopped independently")
