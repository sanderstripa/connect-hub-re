"""CI disposable installed service: managed tunnel, idle update and disable."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import pty
import pwd
import runpy
import select
import socket
import subprocess
import time
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
runpy.run_path("/packaging/installer-smoke.py")
service="connect-hub-re.service"
app=Path("/usr/lib/connect-hub-re")
root=Path("/etc/connect-hub-re/private-network")
dropin=Path("/etc/systemd/system/connect-hub-re.service.d/60-private-network.conf")
marker=Path("/run/connect-hub-re-network/active")
freeze=Path("/run/lock/connect-hub-re-network-maintenance")
identity=pwd.getpwnam("connect-hub-re")
subprocess.run(["systemctl","stop",service],check=True)
root.mkdir(mode=0o750);os.chown(root,0,identity.pw_gid)
source=Path("/fixture")
for src,dst in [("ca.pem","tunnel-ca.pem"),("client.pem","tunnel.pem"),("client.key","tunnel.key")]:
    (root/dst).write_bytes((source/src).read_bytes())
policy=json.loads((source/"policy.json").read_text())
policy.update(certificate=str(root/"tunnel.pem"),private_key=str(root/"tunnel.key"),peer_ca=str(root/"tunnel-ca.pem"))
(root/"tunnel.json").write_text(json.dumps(policy))
for file in root.iterdir():
    secret=file.name=="tunnel.key"
    os.chown(file,identity.pw_uid if secret else 0,identity.pw_gid)
    file.chmod(0o600 if secret else 0o640)

def configure(mode):
    cmd=str(app/"setup-private-network.sh");answer=mode.upper().encode()
    pid,fd=pty.fork()
    if pid==0:os.execv(cmd,[cmd,"--"+mode])
    output=b""
    try:
        deadline=time.monotonic()+15
        while answer+b":" not in output:
            assert time.monotonic()<deadline,"private-network prompt missing"
            if select.select([fd],[],[],.2)[0]:output+=os.read(fd,4096)
        os.write(fd,answer+b"\n")
        while time.monotonic()<deadline:
            status=os.waitpid(pid,os.WNOHANG)
            if status[0]:
                assert os.waitstatus_to_exitcode(status[1])==0,output[-1200:]
                return
            if select.select([fd],[],[],.2)[0]:
                try:output+=os.read(fd,4096)
                except OSError:time.sleep(.1)
        raise RuntimeError("private-network setup did not exit")
    finally:os.close(fd)

configure("enable")
assert "IPAddressAllow=11.79.0.2/32\n" in dropin.read_text() and "IPAddressDeny=" not in dropin.read_text()
fingerprint={str(p):hashlib.sha256(p.read_bytes()).digest() for p in [dropin,*root.iterdir()]}
subprocess.run(["systemctl","start",service],check=True)
origin="http://127.0.0.1:18080"
def login():
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    for _ in range(50):
        try:
            if json.load(opener.open(origin+"/api/v1/health",timeout=1))["storage"]=="ready":break
        except OSError:time.sleep(.1)
    else:raise RuntimeError("managed panel did not start")
    req=urllib.request.Request(origin+"/api/v1/auth/login",data=json.dumps({"username":"fixture","password":"disposable-ci-test-password"}).encode(),headers={"Origin":origin,"Content-Type":"application/json"})
    assert json.load(opener.open(req,timeout=5))["username"]=="fixture"
    return opener
def api(opener,action=None):
    req=urllib.request.Request(origin+"/api/v1/network/private-tunnel",data=None if action is None else json.dumps(action).encode(),headers={"Origin":origin,"Content-Type":"application/json"})
    return json.load(opener.open(req,timeout=5))
def pid():
    return subprocess.check_output(["systemctl","show","-p","MainPID","--value",service]).strip()
def update(expected):
    package=Path("/candidate/update.deb")
    result=subprocess.run([str(app/"update.sh"),"--package",str(package),"--sha256",hashlib.sha256(package.read_bytes()).hexdigest()],capture_output=True,timeout=180)
    assert (result.returncode==0)==expected,(result.returncode,result.stdout[-1600:],result.stderr[-1600:])
    if not expected:assert "останови нативный TLS-туннель" in result.stderr.decode(errors="replace")
    assert not freeze.exists()
def echo(stream,payload):
    stream.sendall(payload);result=b""
    while len(result)<len(payload):
        block=stream.recv(len(payload)-len(result));assert block
        result+=block
    assert result==payload

opener=login()
assert api(opener)["phase"]=="stopped"
assert api(opener,"start")["phase"]=="running" and marker.exists()
before=pid()
with socket.create_connection(("127.0.0.1",19801),timeout=10) as stream:
    echo(stream,b"managed exact peer proof")
    update(False)
    assert pid()==before and marker.exists() and api(opener)["phase"]=="running"
    echo(stream,b"active update refused without disruption")
    assert api(opener,"stop")["phase"]=="stopped"
assert not marker.exists()
update(True)
assert all(hashlib.sha256(Path(p).read_bytes()).digest()==v for p,v in fingerprint.items())
opener=login()
assert api(opener)["phase"]=="stopped"
assert api(opener,"start")["phase"]=="running"
with socket.create_connection(("127.0.0.1",19801),timeout=10) as stream:
    echo(stream,b"same exact managed peer after update")
    assert api(opener,"stop")["phase"]=="stopped"
subprocess.run(["systemctl","stop",service],check=True)
configure("disable")
assert not dropin.exists() and all(Path(p).is_file() for p in fingerprint if p!=str(dropin))
subprocess.run(["systemctl","start",service],check=True)
assert api(login())["phase"]=="not_configured"
print("Installed Debian managed tunnel: exact peer allowlist and real traffic; active maintenance refused, idle upgrade retained configuration, explicit disable verified")
