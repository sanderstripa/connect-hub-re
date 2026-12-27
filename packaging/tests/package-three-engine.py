"""Three independent engine owners in the existing disposable trusted HTTPS guest."""
import base64
import hashlib
import json
import os
import pty
import select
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
assert phase in {"prepare","stop-tuic","finish","upgrade","rollback","dedicated","finish-final"}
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

pointer=Path("/var/lib/connect-hub-re-recovery/current-package")
services=(panel,hy2,tuic,https)
def version():
    return subprocess.check_output(["dpkg-query","-W","-f=${Version}","connect-hub-re"]).strip()
def db():
    for line in env.read_text().splitlines():
        if line.startswith("CONNECT_HUB_DATABASE="):return Path(line.split("=",1)[1])
    return Path("/var/lib/connect-hub-re/connect-hub.sqlite")
def fingerprint():
    files=[Path("/etc/connect-hub-re/https.caddy"),Path("/var/lib/connect-hub-re/tls/cert.pem"),
           Path("/var/lib/connect-hub-re/tls/key.pem"),app/"xray",app/"geoip.dat",app/"geosite.dat",app/"caddy",app/"shoes",app/"tuic-server",
           unit,dropin,Path("/etc/systemd/system/"+hy2),Path("/etc/systemd/system/"+hy2+".d/30-policy.conf")]
    files.extend(Path("/etc/systemd/system/"+panel+".d/"+n) for n in
                 ("30-published-vless.conf","40-hy2-worker.conf","50-tuic-worker.conf"))
    for d in (private,Path("/etc/connect-hub-re/hy2")):
        files.extend(d/f for f in ("publication.json","server.pem","server.key"))
    return [(hashlib.sha256(p.read_bytes()).digest(),p.stat().st_uid,p.stat().st_gid,p.stat().st_mode) for p in files]
def update_to(kind,expected):
    candidate=Path("/package/fixture-triple-"+kind+".deb")
    result=subprocess.run([str(app/"update.sh"),"--package",str(candidate),"--sha256",
        hashlib.sha256(candidate.read_bytes()).hexdigest()],capture_output=True,timeout=180)
    if result.returncode!=expected:
        raise RuntimeError(f"triple {kind} update: {result.returncode} expected {expected}: "
                           +result.stdout[-1600:].decode(errors="replace")+result.stderr[-1600:].decode(errors="replace"))
    return result
def login():
    req=urllib.request.Request(origin+"/api/v1/auth/login",
        data=json.dumps({"username":saved["username"],"password":saved["password"]}).encode(),
        headers={"Origin":origin,"Content-Type":"application/json"})
    with opener.open(req,timeout=10) as r:
        assert json.load(r)["username"]==saved["username"]
        saved["cookie"]=r.headers["Set-Cookie"].split(";",1)[0]
    save()
def tuic_profiles():
    for mode,selection in zip(("native","quic"),saved["tuic"],strict=True):
        result=api(f"/connections/{selection['connection_id']}/clients/{selection['client_id']}/tuic-profile",
                   {"server_host":"tuic.fixture.invalid","local_port":19801,"udp_relay_mode":mode})
        assert result==json.loads(Path("/var/tmp/re-ci-triple-tuic-"+mode).read_text())
def counts():
    until=time.monotonic()+30
    while time.monotonic()<until:
        try:
            x=api("/runtime/xray/usage")["clients"];h=api("/runtime/hy2/users")
            if len(x)==len(h)==1 and x[0]["uplink_bytes"] and x[0]["downlink_bytes"] and h[0]["upload_bytes"] and h[0]["download_bytes"]:
                assert x[0]["client_id"]==saved["xray"]["client_id"] and x[0]["connection_id"]==saved["xray"]["connection_id"]
                assert h[0]["client_id"]==saved["hy2"]["client_id"] and h[0]["connection_id"]==saved["hy2"]["connection_id"]
                system=api("/dashboard/xray/metrics")
                assert system["alloc"]>0 and system["sys"]>=system["alloc"], system
                online=api("/dashboard/xray/online")
                assert isinstance(online,list) and all(key==saved["xray"]["client_id"] for key in online), online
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
    policy_input=Path("/var/tmp/re-triple-tuic-policy.json")
    good={"listen":"11.78.0.2:24444","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.0.5"]}
    policy_input.write_text(json.dumps(good));policy_input.chmod(0o600)
    env_before=env.read_bytes()
    old_pids=[prop(service,"MainPID") for service in (panel,hy2,https)]
    dep=Path("/etc/systemd/system/connect-hub-re.service.d/50-tuic-worker.conf")
    existing_hy_drop=Path("/etc/systemd/system/connect-hub-re-hy2.service.d/30-policy.conf")
    setup=str(app/"setup-tuic-worker.sh")
    def configure(answer,key="/fixture/triple-server.key",success=False,prompt=True):
        pid,fd=pty.fork()
        if pid==0:
            os.execv(setup,[setup,"--policy",str(policy_input),"--certificate","/fixture/triple-fullchain.pem",
                "--key",key,"--engine-binary","/fixture/triple-tuic-server"])
        try:
            log=b""
            deadline=time.monotonic()+35
            while prompt and b"ENABLE:" not in log:
                if time.monotonic()>deadline:raise RuntimeError("TUIC worker setup confirmation not seen")
                if select.select([fd],[],[],.2)[0]:
                    try:log+=os.read(fd,4096)
                    except OSError:raise RuntimeError("TUIC worker setup failed before prompt: "+log[-1600:].decode(errors="replace")) from None
            if prompt:os.write(fd,answer+b"\n")
            deadline=time.monotonic()+70
            while time.monotonic()<deadline:
                result=os.waitpid(pid,os.WNOHANG)
                if result[0]:
                    code=os.waitstatus_to_exitcode(result[1])
                    if (code==0)!=success:raise RuntimeError(f"TUIC worker setup {code}: {log[-1600:].decode(errors='replace')}")
                    assert prompt or b"ENABLE:" not in log
                    return
                if select.select([fd],[],[],.2)[0]:
                    try:log+=os.read(fd,4096)
                    except OSError:time.sleep(.1)
            raise RuntimeError("TUIC worker setup did not exit")
        finally:os.close(fd)
    def unchanged():
        assert [prop(service,"MainPID") for service in (panel,hy2,https)]==old_pids
        assert env.read_bytes()==env_before and prop(panel,"DropInPaths")==old_panel_drop
        assert not any(path.exists() for path in (private,unit,dropin.parent,dep,app/"tuic-server"))
        for entry in ("passwd","group"):
            assert subprocess.run(["getent",entry,worker_name],stdout=subprocess.DEVNULL).returncode!=0
    # Active data engine and changed existing worker policy must refuse before prompt.
    assert api("/runtime/xray","start")["phase"]=="running"
    for _ in range(10):
        journal=api("/dashboard/logs")
        if any(l.get("source")=="Xray" for l in journal["lines"]):break
        time.sleep(0.5)
    # Core output is now classified, never returned as a raw log line.
    allowed_xray_messages = {
        "Xray: core reported a warning", "Xray: core reported an error",
        "Xray: listener address already in use", "Xray: operating system denied access",
        "Xray: listener address unavailable", "Xray startup failed: core rejected runtime initialization",
    }
    core_lines = [l for l in journal["lines"] if l.get("source") == "Xray"]
    assert core_lines and all(l["message"] in allowed_xray_messages for l in core_lines), journal

    configure(b"",prompt=False);unchanged()
    assert api("/runtime/xray")["phase"]=="running"
    assert api("/runtime/xray","stop")["phase"]=="stopped"
    try:
        existing_hy_drop.write_bytes(old_hy_policy+b"# fixture changed policy\n")
        configure(b"",prompt=False);unchanged()
    finally:existing_hy_drop.write_bytes(old_hy_policy)
    configure(b"CANCEL");unchanged()
    configure(b"ENABLE");unchanged() # not yet system-trusted
    command("install","-m","0644","/fixture/triple-ca.crt","/usr/local/share/ca-certificates/re-triple-tuic.crt")
    command("update-ca-certificates")
    configure(b"ENABLE",key="/fixture/key.pem");unchanged()
    policy_input.write_text(json.dumps({**good,"listen":"0.0.0.0:24444"}))
    configure(b"ENABLE");unchanged()
    policy_input.write_text(json.dumps(good))
    configure(b"ENABLE",success=True)
    assert env.read_bytes()==env_before+b"CONNECT_HUB_TUIC_WORKER=true\n"
    assert dep.read_text()=="[Unit]\nWants=connect-hub-re-tuic.service\nAfter=connect-hub-re-tuic.service\n"
    assert dropin.read_bytes().endswith(b"IPAddressAllow=11.78.0.5/32\n")
    assert len({prop(panel,"ControlGroup"),prop(hy2,"ControlGroup"),prop(tuic,"ControlGroup")})==3
    assert subprocess.run(["runuser","-u","connect-hub-re","--","test","-r",str(private/"server.key")]).returncode!=0
    assert subprocess.run(["runuser","-u","connect-hub-re-hy2","--","test","-r",str(private/"server.key")]).returncode!=0
    assert subprocess.run(["runuser","-u",worker_name,"--","test","-r","/etc/connect-hub-re/hy2/server.key"]).returncode!=0
    # Confirm the installed dependency starts the stopped third service on panel start.
    command("systemctl","stop",https,panel,tuic)
    command("systemctl","start",panel,https)
    command("systemctl","is-active","--quiet",tuic)
    assert Path("/run/connect-hub-re-tuic/control.sock").is_socket()
    print("Trusted Debian triple worker setup: active engine, policy change, cancellation, trust failure, mismatched key and wildcard preserved the prior service; dependency start verified")
    for _ in range(60):
        try:
            if api("/health")["storage"]=="ready":break
        except (OSError,RuntimeError):time.sleep(.25)
    else:raise RuntimeError("three-engine panel failed to restart")
    assert prop(https,"MainPID")!="0" and prop(hy2,"MainPID")==old_hy_pid
    assert [hashlib.sha256(p.read_bytes()).digest() for p in https_files]==old_https_hashes
    assert prop(panel,"DropInPaths")==old_panel_drop+" "+str(dep)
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
    for engine in ("xray","hy2","tuic"):assert api("/runtime/"+engine,"start")["phase"]=="running"
    before_pids=[prop(s,"MainPID") for s in services]
    before_env=env.read_bytes()
    old_pointer=pointer.read_bytes()
    old_version=version()
    update_to("next",1)
    assert [prop(s,"MainPID") for s in services]==before_pids
    assert env.read_bytes()==before_env and pointer.read_bytes()==old_pointer and version()==old_version
    assert all(api("/runtime/"+e)["phase"]=="running" for e in ("xray","hy2","tuic"))
    print("Trusted Debian triple update: running engines refused without service interruption")
    save()
    print("Trusted Debian triple coexistence: exact ownership, invalid SNI and collision rejected; seed and exports remain partitioned")
elif phase in {"upgrade","rollback"}:
    assert all(api("/runtime/"+e)["phase"]=="stopped" for e in ("xray","hy2","tuic"))
    before=fingerprint()
    before_version=version()
    before_pointer=pointer.read_bytes()
    before_db=db()
    before_env=env.read_bytes()
    before_pids=[prop(s,"MainPID") for s in services]
    if phase=="upgrade":
        original=dropin.read_bytes()
        try:
            dropin.write_bytes(original+b"# unexpected fixture change\n")
            update_to("next",1)
            assert [prop(s,"MainPID") for s in services]==before_pids
            assert pointer.read_bytes()==before_pointer and version()==before_version
            assert env.read_bytes()==before_env
        finally:dropin.write_bytes(original)
        update_to("next",0)
        assert version()==before_version+b"+tripleok" and pointer.read_bytes()!=before_pointer
        assert db()!=before_db and before_db.is_file()
        assert [x for x in env.read_bytes().splitlines() if not x.startswith(b"CONNECT_HUB_DATABASE=")]==[x for x in before_env.splitlines() if not x.startswith(b"CONNECT_HUB_DATABASE=")]
        api("/auth/session",expected=401)
        print("Trusted Debian triple update: exact policies, TLS identities, DB archive and four-service lifecycle verified")
    else:
        result=update_to("broken",1)
        assert "Предыдущая версия снова отвечает.".encode() in result.stderr+result.stdout
        assert version()==before_version and pointer.read_bytes()==before_pointer
        assert db()==before_db and env.read_bytes()==before_env
        print("Trusted Debian triple rollback: prior package, DB pointer and all TLS identities restored")
    # Old SQLite main-file bytes can legitimately be checkpointed by the prior
    # service on shutdown; retain the exact original path and full profile data.
    assert before_db.is_file()
    assert fingerprint()==before
    assert all(prop(s,"MainPID")!="0" for s in services)
    assert len({prop(s,"ControlGroup") for s in (panel,hy2,tuic)})==3
    login()
    assert all(api("/runtime/"+e)["phase"]=="stopped" for e in ("xray","hy2","tuic"))
    assert api("/network/xray-policy")=={"rules":[{"action":"reject","kind":"domain","value":"unused-policy.fixture.invalid"},{"action":"reject","kind":"geo-ip","value":"PRIVATE"}],"resolvers":[]}
    assert all(a["verified"] for a in api("/network/geodata"))
    original_profiles()
    tuic_profiles()
    for e in ("xray","hy2","tuic"):assert api("/runtime/"+e,"start")["phase"]=="running"
    print("Trusted Debian triple lifecycle: same four native profiles and fresh trusted login retained")
elif phase=="dedicated":
    # The legacy installation/update paths were tested with all services
    # stopped before this opt-in disposable fixture. Switch only Xray to
    # the packaged dedicated account; no production installer claim.
    assert all(api("/runtime/"+e)["phase"]=="stopped" for e in ("xray","hy2","tuic"))
    xunit="connect-hub-re-xray.service"
    xconfig=Path("/etc/connect-hub-re/primary-xray")
    assert not xconfig.exists() and b"CONNECT_HUB_XRAY_WORKER=" not in env.read_bytes()
    old_pids=[prop(service,"MainPID") for service in (hy2,tuic)]
    https_config=Path("/etc/connect-hub-re/https.caddy").read_bytes()
    assert prop(https,"MainPID")!="0"
    old_environment=env.read_bytes()
    # HTTPS Requires=panel; explicitly stopping the panel also stops HTTPS.
    # Start the two units together so systemd retains the declared ordering.
    command("systemctl","stop",https,panel)
    command(str(app/"provision-primary-accounts.sh"))
    fd=os.open(xconfig,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as stream:
        stream.write("ENGINE_BINARY=/usr/lib/connect-hub-re/xray\nENGINE_ARGS=--origin "+origin+" --trojan --vmess --grpc\n")
    with env.open("ab") as stream:stream.write(b"CONNECT_HUB_XRAY_WORKER=true\n")
    command("systemctl","start",xunit)
    command("runuser","-u","connect-hub-re","--",str(app/"connect-hub"),"check-primary-worker","xray","--binary",str(app/"xray"),"--origin",origin,"--trojan","--vmess","--grpc")
    command("systemctl","start",panel,https)
    for _ in range(60):
        try:
            if api("/health")["storage"]=="ready":break
        except (OSError,RuntimeError):time.sleep(.25)
    else:raise RuntimeError("combined dedicated panel failed to restart")
    assert env.read_bytes()==old_environment+b"CONNECT_HUB_XRAY_WORKER=true\n"
    assert [prop(service,"MainPID") for service in (hy2,tuic)]==old_pids
    assert prop(https,"MainPID")!="0" and Path("/etc/connect-hub-re/https.caddy").read_bytes()==https_config
    assert len({prop(s,"ControlGroup") for s in (panel,xunit,hy2,tuic)})==4
    assert api("/runtime/xray")["phase"]=="stopped"
    original_profiles()
    tuic_profiles()
    for e in ("xray","hy2","tuic"):assert api("/runtime/"+e,"start")["phase"]=="running"
    xpid=prop(xunit,"MainPID")
    assert int(xpid)>0
    command("systemctl","restart",panel,https)
    for _ in range(60):
        try:
            if api("/health")["storage"]=="ready":break
        except (OSError,RuntimeError):time.sleep(.25)
    else:raise RuntimeError("combined dedicated panel restart failed")
    assert prop(xunit,"MainPID")==xpid
    assert [prop(service,"MainPID") for service in (hy2,tuic)]==old_pids
    assert prop(https,"MainPID")!="0" and Path("/etc/connect-hub-re/https.caddy").read_bytes()==https_config
    assert all(api("/runtime/"+e)["phase"]=="running" for e in ("xray","hy2","tuic"))
    print("Combined trusted HTTPS fixture: dedicated Xray retained its independent service and all profiles across panel restart")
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
    if phase=="finish-final":session.unlink()
    print("Trusted Debian triple coexistence: both remaining engines relayed further real traffic and stopped independently")
