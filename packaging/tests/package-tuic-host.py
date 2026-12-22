"""Explicit managed TUIC fixture, disposable installed Debian guest only."""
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
def check(success):
    r=subprocess.run(["runuser","-u",account,"--","env","-i","PATH=/usr/bin:/bin",binary,"check-tuic-deployment"],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    assert (r.returncode==0)==success,r.stderr[-600:].decode(errors="replace")
    return r.stdout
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
assert phase in {"prepare","verify"}
if phase=="prepare":
    command("systemctl","start",service);ready()
    assert subprocess.check_output(["systemctl","show","-p","DropInPaths","--value",service]).strip()==b""
    command("install","-d","-m","0750","-g",account,str(policy.parent))
    command("install","-m","0755","/fixture/server","/usr/lib/connect-hub-re/tuic-server")
    command("install","-m","0644","/fixture/fullchain.pem",str(policy.parent/"server.pem"))
    command("install","-m","0640","-g",account,"/fixture/server.key",str(policy.parent/"server.key"))
    good={"listen":"11.78.2.2:24443","sni":"tuic.fixture.invalid","allowed_hosts":["11.78.2.3"]}
    policy.write_text(json.dumps(good));policy.chmod(0o644)
    check(False) # dedicated CA not yet trusted by the guest
    command("install","-m","0644","/fixture/ca.crt","/usr/local/share/ca-certificates/re-tuic-fixture.crt")
    command("update-ca-certificates")
    command("install","-m","0640","-g",account,"/fixture/wrong.key",str(policy.parent/"server.key"))
    check(False)
    command("install","-m","0640","-g",account,"/fixture/server.key",str(policy.parent/"server.key"))
    policy.write_text(json.dumps({**good,"listen":"0.0.0.0:24443"}));check(False)
    policy.write_text(json.dumps(good))
    rendered=check(True)
    assert rendered==b"[Service]\n# Managed TUIC: exact bidirectional host allowlist; default deny remains.\nIPAddressAllow=11.78.2.3/32\n"
    command("systemctl","stop",service)
    dropin.parent.mkdir(mode=0o755)
    dropin.write_bytes(rendered);dropin.chmod(0o644)
    with env.open("a") as f:f.write("CONNECT_HUB_TUIC_MANAGED=true\n")
    command("systemctl","daemon-reload")
    assert subprocess.check_output(["systemctl","show","-p","DropInPaths","--value",service]).strip()==str(dropin).encode()
    command("systemctl","start",service);ready()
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
    store("ids",[u["id"] for u in users[:2]])
    print("Installed Debian managed TUIC: exact endpoint, trusted certificate, mismatched key and wildcard rejected; native profiles issued")
else:
    ready()
    ids=json.loads(Path("/var/tmp/re-tuic-ids").read_text())
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        rows=api("/runtime/tuic/users")
        assert {r["client_id"] for r in rows}==set(ids)
        if all(r["upload_bytes"]>0 and r["download_bytes"]>0 for r in rows):break
        time.sleep(.2)
    else:raise RuntimeError("actual TUIC native-client byte counters not observed")
    assert api("/runtime/tuic","stop")["phase"]=="stopped"
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:probe.bind(("11.78.2.2",24443))
    print("Installed Debian managed TUIC: distinct actual byte counts and exact listener shutdown verified")
