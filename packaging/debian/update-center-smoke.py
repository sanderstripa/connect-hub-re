"""Real installed update coordinator against an isolated TLS fixture.
No test-only release source in the product, no public repo publication.
The disposable guest trusts only its own fixture CA for the fixed GitHub URL.
"""
import hashlib
import http.cookiejar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
import zipfile

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
assert os.geteuid()==0 and Path("/proc/1/comm").read_text().strip()=="systemd"
root=Path("/tmp/re-update-center-fixture")
root.mkdir(mode=0o700)
package=Path("/fixture/connect-hub-re_amd64.deb")
xray=Path("/fixture/xray.zip")
package_sha=hashlib.sha256(package.read_bytes()).hexdigest()
assert hashlib.sha256(xray.read_bytes()).hexdigest()=="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"

# Actual ordinary install and restart, not a bypassed fixture service.
context=runpy.run_path("/packaging/installer-smoke.py")
origin=context["origin"]
password=context["credential"].decode()
subprocess.check_call(["systemctl","start","connect-hub-re.service"])
subprocess.check_call(["systemctl","is-enabled","--quiet","connect-hub-re-updates.service"])
subprocess.check_call(["systemd-analyze","verify","connect-hub-re-updates.service"])

def login():
    session=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    for _ in range(40):
        try:
            if json.load(session.open(origin+"/api/v1/health",timeout=1))["storage"]=="ready":break
        except OSError:pass
        time.sleep(.25)
    else: raise AssertionError("panel did not return")
    req=urllib.request.Request(origin+"/api/v1/auth/login",
        data=json.dumps({"username":"fixture","password":password}).encode(),headers={"Origin":origin,"Content-Type":"application/json"})
    assert json.load(session.open(req,timeout=5))["username"]=="fixture"
    return session
session=login()
endpoint=origin+"/api/v1/maintenance/update-center"

# No Internet access in the guest; the actual fixed HTTPS host is a
# loopback-only synthetic origin with a private test CA and real TLS.
def openssl(*args):
    subprocess.check_call(["openssl",*args],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Disposable Update CA",
    "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
    "-keyout",str(root/"ca.key"),"-out",str(root/"ca.crt"))
openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=github.com","-keyout",str(root/"server.key"),"-out",str(root/"server.csr"))
ext=root/"server.ext"
ext.write_text("subjectAltName=DNS:github.com\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
openssl("x509","-req","-days","1","-in",str(root/"server.csr"),"-CA",str(root/"ca.crt"),"-CAkey",str(root/"ca.key"),
    "-CAcreateserial","-extfile",str(ext),"-out",str(root/"server.crt"))
subprocess.check_call(["install","-m","0644",str(root/"ca.crt"),"/usr/local/share/ca-certificates/re-update-fixture.crt"])
subprocess.check_call(["update-ca-certificates"],stdout=subprocess.DEVNULL)
assert "github.com" in Path("/etc/hosts").read_text()
# No external APT sources; check reports APT unavailable independently.
source_root=Path("/etc/apt/sources.list.d")
for i,p in enumerate([Path("/etc/apt/sources.list"),*source_root.glob("*.list"),*source_root.glob("*.sources")]):
    if p.exists() or p.is_symlink():shutil.move(str(p),str(root/f"source-{i}"))

latest="/sanderstripa/connect-hub-re/releases/latest/download/SHA256SUMS"
manifest="/sanderstripa/connect-hub-re/releases/download/v1.0.1/SHA256SUMS"
asset="/sanderstripa/connect-hub-re/releases/download/v1.0.1/connect-hub-re_amd64.deb"
geo="/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
published_sha="0"*64
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def do_HEAD(self):
        if self.path!=latest:return self.send_error(404)
        self.send_response(302);self.send_header("Location","https://github.com"+manifest);self.end_headers()
    def do_GET(self):
        if self.path==manifest:
            payload=(published_sha+"  connect-hub-re_amd64.deb\n").encode()
            self.send_response(200);self.send_header("Content-Length",str(len(payload)));self.end_headers()
            self.wfile.write(payload);return
        file=package if self.path==asset else xray if self.path==geo else None
        if file is None:return self.send_error(404)
        self.send_response(200);self.send_header("Content-Length",str(file.stat().st_size));self.end_headers()
        with file.open("rb") as source:shutil.copyfileobj(source,self.wfile)
server=ThreadingHTTPServer(("127.0.0.1",443),Handler)
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(root/"server.crt",root/"server.key")
server.socket=tls.wrap_socket(server.socket,server_side=True)
threading.Thread(target=server.serve_forever,daemon=True).start()

def read():
    return json.load(session.open(endpoint,timeout=10))

def send(body,wanted=202,owner=None,header=origin):
    req=urllib.request.Request(endpoint,data=json.dumps(body).encode(),headers={"Origin":header,"Content-Type":"application/json"})
    try:
        with (owner or session).open(req,timeout=10) as response:
            assert response.status==wanted,response.status
    except urllib.error.HTTPError as error:
        assert error.code==wanted,(error.code,error.read())

def finished(action, limit=120):
    deadline=time.monotonic()+limit
    while time.monotonic()<deadline:
        try:
            current=read()
            job=current.get("operation")
            if job and job["action"]==action and job["state"]!="running":return current
        except urllib.error.HTTPError as e:
            if e.code!=401:raise
            # Verified native panel update replaces the active SQLite copy
            # and deliberately invalidates existing sessions.
            globals()["session"]=login()
        except OSError:pass
        time.sleep(.35)
    raise AssertionError(f"update operation timed out: {action}")

def check():
    for _ in range(30):
        if read()["control_available"]:break
        time.sleep(.25)
    else:raise AssertionError("private updater unavailable")
    send({"action":"check"})
    checked=finished("check")
    assert checked["operation"]["state"] in ("partial","succeeded"),checked
    assert checked["checked_at"] and checked["generation"],checked
    return checked

try:
    unauth=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    send({"action":"check"},401,owner=unauth)
    send({"action":"check"},403,header="https://other.invalid")
    send({"action":"check","url":"https://other.invalid"},422)
    # Even UID 0 is not the expected socket peer; root CLI remains separate.
    with socket.socket(socket.AF_UNIX) as unexpected:
        unexpected.settimeout(3)
        unexpected.connect("/run/connect-hub-re-updates/control.sock")
        payload=b'{"action":"check"}'
        try:
            unexpected.sendall(struct.pack("!I",len(payload))+payload)
            assert not unexpected.recv(1)
        except (BrokenPipeError,ConnectionResetError):pass

    base=check()
    assert base["release"]["available"]=="1.0.1" and base["release"]["state"]=="available",base
    send({"action":"panel","generation":"wrong"},409)
    send({"action":"reboot","generation":base["generation"]},409)
    old=base["release"]["installed"]
    send({"action":"panel","generation":base["generation"]})
    bad=finished("panel")
    assert bad["operation"]["state"]=="failed",bad
    assert subprocess.check_output(["dpkg-query","-W","-f=${Version}","connect-hub-re"],text=True)==old
    assert json.load(session.open(origin+"/api/v1/health",timeout=5))["storage"]=="ready"
    published_sha=package_sha
    approved=check()
    assert approved["release"]["sha256"]==package_sha,approved
    send({"action":"panel","generation":approved["generation"]})
    done=finished("panel")
    assert done["operation"]["state"]=="succeeded",done
    assert subprocess.check_output(["dpkg-query","-W","-f=${Version}","connect-hub-re"],text=True)=="1.0.1"
    session=login()
    assert json.load(session.open(origin+"/api/v1/settings/panel",timeout=5))["storage_backend"]=="SQLite"
    for _ in range(30):
        if read()["control_available"]:break
        time.sleep(.25)
    else:raise AssertionError("updated coordinator did not restart")
    print("Installed Debian update center: fixed HTTPS stable release discovery, bad SHA refused, exact package update and re-login through native rollback-capable installer, updater survived panel restart")

    # Actual checksum-pinned independent GeoFiles installation for an exact
    # configured Xray binary. Only missing files are published.
    app=Path("/usr/lib/connect-hub-re")
    with zipfile.ZipFile(xray) as z:
        (app/"xray").write_bytes(z.read("xray"))
    (app/"xray").chmod(0o755)
    config=Path("/etc/connect-hub-re/environment")
    with config.open("a") as f:f.write("CONNECT_HUB_XRAY_BINARY=/usr/lib/connect-hub-re/xray\n")
    subprocess.check_call(["systemctl","restart","connect-hub-re.service"])
    session=login()
    g=check()
    assert {row["name"]:row["state"] for row in g["geo_files"]}=={"geoip.dat":"missing","geosite.dat":"missing"},g
    send({"action":"geo_ip","generation":g["generation"]})
    result=finished("geo_ip")
    assert result["operation"]["state"]=="succeeded",result
    good={"geoip.dat":"283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4",
          "geosite.dat":"daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7"}
    assert hashlib.sha256((app/"geoip.dat").read_bytes()).hexdigest()==good["geoip.dat"]
    assert not (app/"geosite.dat").exists()
    first_inode=(app/"geoip.dat").stat().st_ino
    g=check()
    send({"action":"geo_all","generation":g["generation"]})
    result=finished("geo_all")
    assert result["operation"]["state"]=="succeeded",result
    assert (app/"geoip.dat").stat().st_ino==first_inode
    for name,digest in good.items():
        assert hashlib.sha256((app/name).read_bytes()).hexdigest()==digest
    (app/"geosite.dat").write_bytes(b"disposable-custom-asset")
    g=check()
    assert any(row["name"]=="geosite.dat" and row["state"]=="unknown" for row in g["geo_files"])
    send({"action":"geo_site","generation":g["generation"]},409)
    assert (app/"geosite.dat").read_bytes()==b"disposable-custom-asset"
    print("Installed Debian GeoFiles: separate exact pinned file and all-missing operation, existing asset inode retained, custom asset refused, real HTTPS checksum validation")
finally:
    server.shutdown()
