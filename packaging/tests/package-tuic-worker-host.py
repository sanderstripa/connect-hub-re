"""Dedicated unprivileged worker and local panel in a disposable Debian guest."""
import http.cookiejar
import json
import os
from pathlib import Path
import pwd
import grp
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
assert os.geteuid()==0
assert Path("/proc/1/comm").read_text().strip()=="systemd"
phase=sys.argv[1]
assert phase in {"prepare","restart-panel","finish"}
origin="http://127.0.0.1:18080"
panel="connect-hub-re.service"
worker_name="connect-hub-re-tuic"
worker="connect-hub-re-tuic.service"
private=Path("/etc/connect-hub-re/tuic")
control=Path("/run/connect-hub-re-tuic/control.sock")
profile=Path("/var/tmp/re-tuic-worker-profile")
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def command(*args):
    subprocess.run(args,check=True,stdout=subprocess.DEVNULL)
def api(path,body=None,method=None,status=200):
    req=urllib.request.Request(origin+"/api/v1"+path,method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Origin":origin,"Content-Type":"application/json"})
    try:
        with opener.open(req,timeout=65) as res:
            assert res.status==status
            return json.load(res) if res.status!=204 else None
    except urllib.error.HTTPError as error:
        if error.code!=status:
            raise RuntimeError(f"unexpected {path}: {error.code}, expected {status}") from None
        return None
def ready():
    for _ in range(80):
        try:
            if api("/health")["storage"]=="ready":break
        except OSError:time.sleep(.25)
    else:raise RuntimeError("installed panel is not ready")
    assert api("/auth/login",{"username":"fixture","password":"disposable-ci-test-password"})["username"]=="fixture"
def systemctl_prop(unit,prop):
    return subprocess.check_output(["systemctl","show","-p",prop,"--value",unit],text=True).strip()
def worker_start():
    command("systemctl","start",worker)
    assert control.is_socket() and control.stat().st_mode&0o777==0o660
def reject_root_socket():
    request=b'{"op":"status"}'
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(4)
        s.connect(str(control))
        try:
            s.sendall(struct.pack("!I",len(request))+request)
            assert not s.recv(4),"root UID unexpectedly accepted by worker IPC"
        except (BrokenPipeError,ConnectionResetError):
            pass
def effective_uid(pid):
    line=next(x for x in Path(f"/proc/{pid}/status").read_text().splitlines() if x.startswith("Uid:"))
    return int(line.split()[2])
def identity_and_children(expect_child):
    wpid=int(systemctl_prop(worker,"MainPID"))
    ppid=int(systemctl_prop(panel,"MainPID"))
    assert wpid>0 and ppid>0 and wpid!=ppid
    wuid=pwd.getpwnam(worker_name).pw_uid
    puid=pwd.getpwnam("connect-hub-re").pw_uid
    assert wuid!=puid
    assert effective_uid(wpid)==wuid
    assert effective_uid(ppid)==puid
    wcgroup=systemctl_prop(worker,"ControlGroup")
    pcgroup=systemctl_prop(panel,"ControlGroup")
    assert wcgroup and pcgroup and wcgroup!=pcgroup
    pids=Path("/sys/fs/cgroup"+wcgroup+"/cgroup.procs").read_text().split()
    children=[int(pid) for pid in pids if pid!=str(wpid) and Path("/proc/"+pid+"/exe").exists()
        and os.readlink("/proc/"+pid+"/exe")=="/usr/lib/connect-hub-re/tuic-server"]
    assert bool(children)==expect_child
    assert all(effective_uid(pid)==wuid for pid in children)
    return wpid,children
def observed_bytes():
    for _ in range(100):
        rows=api("/runtime/tuic/users")
        if len(rows)==2 and all(r["upload_bytes"]>0 and r["download_bytes"]>0 for r in rows):return
        time.sleep(.2)
    raise RuntimeError("worker did not report independent client traffic")
def new_record():
    return {"name":"Worker TUIC fixture","protocol":"tuic","listen":"11.78.2.2",
        "port":24443,"enabled":True,"settings":{"sni":"tuic.fixture.invalid","congestion_control":"cubic","max_idle_time":10,"alpn":["h3"]}}

if phase=="prepare":
    command("systemctl","start",panel)
    ready()
    command("useradd","--system","--user-group","--no-create-home","--shell","/usr/sbin/nologin",worker_name)
    command("install","-d","-m","0750","-g",worker_name,str(private))
    command("install","-m","0755","/fixture/server","/usr/lib/connect-hub-re/tuic-server")
    command("install","-m","0640","-g",worker_name,"/fixture/server.key",str(private/"server.key"))
    command("install","-m","0644","/fixture/fullchain.pem",str(private/"server.pem"))
    policy=private/"publication.json"
    policy.write_text(json.dumps({"listen":"11.78.2.2:24443","sni":"tuic.fixture.invalid",
        "allowed_hosts":["11.78.2.3"]}))
    policy.chmod(0o644)
    command("install","-m","0644","/fixture/ca.crt","/usr/local/share/ca-certificates/re-tuic-fixture.crt")
    command("update-ca-certificates")
    unit="/etc/systemd/system/"+worker
    command("install","-m","0644","/usr/lib/connect-hub-re/"+worker,unit)
    dropin=Path(unit+".d/30-policy.conf")
    command("install","-d","-m","0755",str(dropin.parent))
    generated=subprocess.check_output(["runuser","-u",worker_name,"--","/usr/lib/connect-hub-re/connect-hub","check-tuic-deployment"])
    assert generated==b"[Service]\n# Managed TUIC: exact bidirectional host allowlist; default deny remains.\nIPAddressAllow=11.78.2.3/32\n"
    dropin.write_bytes(generated);dropin.chmod(0o644)
    command("systemctl","daemon-reload")
    worker_start()
    reject_root_socket()
    # Group membership alone grants filesystem connect, not application authorization.
    group_probe=subprocess.run(["runuser","-u",worker_name,"-g",worker_name,"-G","connect-hub-re","--","python3","-c",
        "import socket,struct; s=socket.socket(socket.AF_UNIX); s.settimeout(4); s.connect('/run/connect-hub-re-tuic/control.sock'); "
        "r=b'{\"op\":\"status\"}'; "
        "\ntry: s.sendall(struct.pack('!I',len(r))+r); assert not s.recv(4)\nexcept (BrokenPipeError,ConnectionResetError): pass"],check=True)
    assert control.stat().st_uid==pwd.getpwnam(worker_name).pw_uid
    assert control.stat().st_gid==grp.getgrnam("connect-hub-re").gr_gid
    assert subprocess.run(["runuser","-u","connect-hub-re","--","test","-r",str(private/"server.key")]).returncode!=0
    assert Path("/var/lib/connect-hub-re").stat().st_mode&0o077==0
    assert subprocess.run(["runuser","-u",worker_name,"-g",worker_name,"-G","connect-hub-re","--","test","-r","/var/lib/connect-hub-re/connect-hub.sqlite"]).returncode!=0
    env=Path("/etc/connect-hub-re/environment")
    with env.open("a") as f:f.write("CONNECT_HUB_TUIC_WORKER=true\n")
    # Respect the default systemd 10-second start-rate window after the
    # preceding rapid disposable installer/rollback lifecycle checks.
    time.sleep(11)
    command("systemctl","restart",panel)
    ready()
    assert api("/runtime/tuic")["phase"]=="stopped"
    assert not systemctl_prop(panel,"DropInPaths")
    identity_and_children(False)
    conn=api("/connections",new_record(),status=201)
    for mode in ("native","quic"):
        credentials=api("/runtime/tuic/credentials",{},method="POST")
        c=api(f"/connections/{conn['id']}/clients",{"name":mode,"enabled":True,"credentials":credentials},status=201)
        route=f"/connections/{conn['id']}/clients/{c['id']}/tuic-profile"
        api(route,{"server_host":"wrong.fixture.invalid","local_port":19801,"udp_relay_mode":mode},status=400)
        result=api(route,{"server_host":"tuic.fixture.invalid","local_port":19801,"udp_relay_mode":mode})
        fd=os.open(str(profile)+"-"+mode,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:json.dump(result,f)
    assert api("/runtime/tuic","validate")["phase"]=="stopped"
    assert api("/runtime/tuic","start")["phase"]=="running"
    identity_and_children(True)
    api("/connections",new_record(),status=409)
    print("Installed Debian TUIC worker: distinct UID/cgroup, TLS key and database separation, root IPC rejected, panel service unchanged")
elif phase=="restart-panel":
    ready()
    observed_bytes()
    before=identity_and_children(True)
    # Respect the default systemd 10-second start-rate window after the
    # preceding rapid disposable installer/rollback lifecycle checks.
    time.sleep(11)
    command("systemctl","restart",panel)
    ready()
    assert api("/runtime/tuic")["phase"]=="running"
    assert identity_and_children(True)==before
    api("/connections",new_record(),status=409)
    print("Installed Debian TUIC worker: panel restart retained exact running engine; configuration remained locked")
else:
    ready()
    observed_bytes()
    assert api("/runtime/tuic","stop")["phase"]=="stopped"
    identity_and_children(False)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:probe.bind(("11.78.2.2",24443))
    command("systemctl","stop",worker)
    status=api("/runtime/tuic")
    assert status["phase"]=="failed" and "unknown" in status["message"]
    api("/connections",new_record(),status=409)
    # A worker restart creates a fresh stopped instance, never auto-starts.
    worker_start()
    assert api("/runtime/tuic")["phase"]=="stopped"
    identity_and_children(False)
    for mode in ("native","quic"):Path(str(profile)+"-"+mode).unlink()
    print("Installed Debian TUIC worker: real counters, manual shutdown, unavailable state blocked mutation, restart remained stopped")
