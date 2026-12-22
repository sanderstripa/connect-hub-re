"""Explicit managed TUIC fixture, disposable installed Debian guest only."""
import hashlib
import pty
import select
import http.cookiejar
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
assert os.geteuid()==0
assert Path("/proc/1/comm").read_text().strip()=="systemd"
service="connect-hub-re.service"
account="connect-hub-re"
binary="/usr/lib/connect-hub-re/connect-hub"
policy=Path("/etc/connect-hub-re/tuic/publication.json")
dropin=Path("/etc/systemd/system/connect-hub-re.service.d/45-managed-tuic.conf")
env=Path("/etc/connect-hub-re/environment")
origin="http://127.0.0.1:18080"
prefix=origin+"/api/v1"
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def api(path,body=None,status=200,method=None):
    req=urllib.request.Request(prefix+path,method=method,data=None if body is None else json.dumps(body).encode(),
        headers={"Origin":origin,"Content-Type":"application/json"})
    try:
        with opener.open(req,timeout=40) as resp:
            assert resp.status==status
            return json.load(resp) if resp.status!=204 else None
    except urllib.error.HTTPError as error:
        if error.code!=status:raise RuntimeError(f"unexpected {path}: {error.code}, expected {status}") from None
        return None
def command(*args):subprocess.run(args,check=True,stdout=subprocess.DEVNULL)
def ready():
    deadline=time.monotonic()+25
    while time.monotonic()<deadline:
        try:
            if api("/health")["storage"]=="ready":break
        except OSError:time.sleep(.2)
    else:raise RuntimeError("installed panel is not ready")
    assert api("/auth/login",{"username":"fixture","password":"disposable-ci-test-password"})["username"]=="fixture"
setup="/usr/lib/connect-hub-re/setup-tuic-engine.sh"
updater="/usr/lib/connect-hub-re/update.sh"
policy_path=Path("/var/tmp/re-tuic-policy.json")
current=Path("/var/lib/connect-hub-re-recovery/current-package")
def service_pid():
    return subprocess.check_output(["systemctl","show","-p","MainPID","--value",service]).strip()
def installed_version():
    return subprocess.check_output(["dpkg-query","-W","-f=${Version}","connect-hub-re"]).strip()
def active_db():
    for line in env.read_text().splitlines():
        if line.startswith("CONNECT_HUB_DATABASE="):return Path(line.split("=",1)[1])
    return Path("/var/lib/connect-hub-re/connect-hub.sqlite")
def unchanged(pid,previous):
    assert service_pid()==pid and pid!=b"0"
    assert env.read_bytes()==previous
    assert not policy.parent.exists() and not dropin.parent.exists() and not Path("/usr/lib/connect-hub-re/tuic-server").exists()
def fingerprint():
    return [hashlib.sha256(p.read_bytes()).digest() for p in (policy,policy.parent/"server.pem",
        policy.parent/"server.key",Path("/usr/lib/connect-hub-re/tuic-server"),dropin)]
def update_to(kind,expected):
    candidate=Path("/package/fixture-tuic-"+kind+".deb")
    result=subprocess.run([updater,"--package",str(candidate),"--sha256",hashlib.sha256(candidate.read_bytes()).hexdigest()],
        stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=140)
    if result.returncode!=expected:
        raise RuntimeError(f"managed TUIC {kind}: update returned {result.returncode}: {result.stdout[-1800:].decode(errors='replace')}")
def configure(answer, key="/fixture/server.key", success=False):
    pid,fd=pty.fork()
    if pid==0:
        os.execv(setup,[setup,"--policy",str(policy_path),"--certificate","/fixture/fullchain.pem",
            "--key",key,"--engine-binary","/fixture/server"])
    try:
        log=b""
        deadline=time.monotonic()+35
        while b"ENABLE:" not in log:
            if time.monotonic()>deadline: raise RuntimeError("TUIC setup confirmation not seen")
            if select.select([fd],[],[],.2)[0]:
                try: log+=os.read(fd,4096)
                except OSError:
                    raise RuntimeError(f"TUIC setup failed before confirmation: {log[-1600:].decode(errors='replace')}") from None
        os.write(fd,answer+b"\n")
        deadline=time.monotonic()+55
        while time.monotonic()<deadline:
            result=os.waitpid(pid,os.WNOHANG)
            if result[0]:
                code=os.waitstatus_to_exitcode(result[1])
                if (code==0)!=success:
                    raise RuntimeError(f"unexpected TUIC setup status {code}: {log[-1600:].decode(errors='replace')}")
                return code
            if select.select([fd],[],[],.2)[0]:
                try: log+=os.read(fd,4096)
                except OSError: time.sleep(.1)
        raise RuntimeError("TUIC setup did not exit")
    finally: os.close(fd)

def create(listen,sni):
    return api("/connections",{"name":"TUIC fixture","protocol":"tuic","listen":listen,"port":24443,
        "enabled":True,"settings":{"sni":sni,"congestion_control":"cubic","max_idle_time":10,"alpn":["h3"]}},201)
def create_client(connection,name,enabled=True):
    creds=api("/runtime/tuic/credentials",{},method="POST")
    return api(f"/connections/{connection['id']}/clients",{"name":name,"enabled":enabled,"credentials":creds},201)
def store(name,obj):
    fd=os.open("/var/tmp/re-tuic-"+name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as f:json.dump(obj,f)
phase=sys.argv[1]
assert phase in {"prepare","verify","upgrade","rollback","verify-final"}
if phase=="prepare":
    command("systemctl","start",service);ready()
    assert subprocess.check_output(["systemctl","show","-p","DropInPaths","--value",service]).strip()==b""
    good={"listen":"11.78.2.2:24443","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.2.3"]}
    policy_path.write_text(json.dumps(good));policy_path.chmod(0o600)
    pid=service_pid()
    previous=env.read_bytes()
    configure(b"CANCEL");unchanged(pid,previous)
    configure(b"ENABLE");unchanged(pid,previous) # CA not yet trusted
    command("install","-m","0644","/fixture/ca.crt","/usr/local/share/ca-certificates/re-tuic-fixture.crt")
    command("update-ca-certificates")
    configure(b"ENABLE",key="/fixture/wrong.key");unchanged(pid,previous)
    policy_path.write_text(json.dumps({**good,"listen":"0.0.0.0:24443"}))
    configure(b"ENABLE");unchanged(pid,previous)
    policy_path.write_text(json.dumps(good))
    configure(b"ENABLE",success=True)
    assert service_pid()!=pid
    assert env.read_bytes()==previous+b"CONNECT_HUB_TUIC_MANAGED=true\n"
    assert dropin.read_bytes()==b"[Service]\n# Managed TUIC: exact bidirectional host allowlist; default deny remains.\nIPAddressAllow=11.78.2.3/32\n"
    ready()
    print("Installed Debian managed TUIC setup: cancellation, trust failure, mismatched key and wildcard preserved the prior service")
    assert api("/runtime/tuic")["phase"]=="stopped"
    wrong=create("11.78.2.2","wrong.fixture.invalid");create_client(wrong,"wrong")
    api("/runtime/tuic","start",409)
    api(f"/connections/{wrong['id']}",status=204,method="DELETE")
    conn=create("11.78.2.2","tuic.fixture.invalid")
    users=[create_client(conn,"native"),create_client(conn,"quic"),create_client(conn,"disabled",False)]
    for c,mode in zip(users[:2],["native","quic"]):
        route=f"/connections/{conn['id']}/clients/{c['id']}/tuic-profile"
        api(route,{"server_host":"wrong.fixture.invalid","local_port":19801,"udp_relay_mode":mode},400)
        p=api(route,{"server_host":"tuic.fixture.invalid","local_port":19801,"udp_relay_mode":mode})
        store(mode,p)
    assert api("/runtime/tuic","validate")["phase"]=="stopped"
    assert api("/runtime/tuic","start")["phase"]=="running"
    store("ids",{"connection":conn["id"],"clients":[u["id"] for u in users[:2]]})
    print("Installed Debian managed TUIC: exact endpoint, trusted certificate, mismatched key and wildcard rejected; native profiles issued")
elif phase in {"upgrade","rollback"}:
    ready()
    assert api("/runtime/tuic")["phase"]=="stopped"
    before=fingerprint()
    before_version=installed_version()
    before_pointer=current.read_bytes()
    before_db=active_db()
    before_env=env.read_bytes()
    pid=service_pid()
    if phase=="upgrade":
        original=dropin.read_bytes()
        try:
            dropin.write_bytes(original+b"# unexpected fixture change\n")
            update_to("next",1)
            assert service_pid()==pid and current.read_bytes()==before_pointer and installed_version()==before_version
        finally:dropin.write_bytes(original)
        update_to("next",0)
        assert current.read_bytes()!=before_pointer and installed_version()!=before_version
        assert active_db()!=before_db and before_db.is_file()
        assert [x for x in env.read_bytes().splitlines() if not x.startswith(b"CONNECT_HUB_DATABASE=")]==[x for x in before_env.splitlines() if not x.startswith(b"CONNECT_HUB_DATABASE=")]
        api("/auth/session",status=401)
        print("Installed Debian managed TUIC update: exact policy, TLS files, original database and package pointer retained")
    else:
        update_to("broken",1)
        assert current.read_bytes()==before_pointer and installed_version()==before_version
        assert active_db()==before_db and env.read_bytes()==before_env
        print("Installed Debian managed TUIC rollback: failed startup restored exact prior package, DB pointer and policy")
    assert fingerprint()==before
    ready()
    ids=json.loads(Path("/var/tmp/re-tuic-ids").read_text())
    for c,mode in zip(ids["clients"],["native","quic"]):
        route=f"/connections/{ids['connection']}/clients/{c}/tuic-profile"
        result=api(route,{"server_host":"tuic.fixture.invalid","local_port":19801,"udp_relay_mode":mode})
        assert result==json.loads(Path("/var/tmp/re-tuic-"+mode).read_text())
    assert api("/runtime/tuic")["phase"]=="stopped"
    assert api("/runtime/tuic","start")["phase"]=="running"
    print("Installed Debian managed TUIC lifecycle: exact original native profiles and fresh login retained")
else:
    ready()
    ids=json.loads(Path("/var/tmp/re-tuic-ids").read_text())["clients"]
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        rows=api("/runtime/tuic/users")
        assert {r["client_id"] for r in rows}==set(ids)
        if all(r["upload_bytes"]>0 and r["download_bytes"]>0 for r in rows):break
        time.sleep(.2)
    else:raise RuntimeError("actual TUIC native-client byte counters not observed")
    if b"+tuicok" not in installed_version():
        pid=service_pid();pointer=current.read_bytes();ver=installed_version()
        update_to("next",1)
        assert service_pid()==pid and current.read_bytes()==pointer and installed_version()==ver
        assert api("/runtime/tuic")["phase"]=="running"
        print("Installed Debian managed TUIC update: running engine refused without interrupting the service")
    assert api("/runtime/tuic","stop")["phase"]=="stopped"
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:probe.bind(("11.78.2.2",24443))
    if phase=="verify-final":
        for name in ("native","quic","ids","policy.json"):
            p=Path("/var/tmp/re-tuic-"+name)
            if p.exists():p.unlink()
    print("Installed Debian managed TUIC: distinct actual byte counts and exact listener shutdown verified")
