"""CI-only: actual native packaged mTLS tunnel, independent disposable hosts."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

assert os.getenv("GITHUB_ACTIONS")=="true", "requires disposable GitHub runner"
package=Path(sys.argv[1]).resolve()
network="re-private-tunnel-test"
server="re-private-tunnel-host"
managed="re-private-tunnel-managed"
image="connect-hub-re-test"

def run(args,**kw):
    return subprocess.run(args,check=True,**kw)

def openssl(root,*args):
    run(["openssl",*args],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def issue(root,name,server_role):
    openssl(root,"req","-new","-newkey","rsa:2048","-nodes","-subj",f"/CN={name}.fixture.invalid","-keyout",f"{name}.key","-out",f"{name}.csr")
    ext=root/f"{name}.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="+("serverAuth\nsubjectAltName=DNS:server.fixture.invalid\n" if server_role else "clientAuth\n"))
    openssl(root,"x509","-req","-days","1","-in",f"{name}.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-extfile",ext.name,"-out",f"{name}.pem")

def pin(root,name):
    return hashlib.sha256(subprocess.check_output(["openssl","x509","-in",str(root/f"{name}.pem"),"-outform","DER"])).hexdigest()

with tempfile.TemporaryDirectory(prefix="re-tunnel-") as path:
    root=Path(path)
    run(["dpkg-deb","-x",str(package),str(root/"package")])
    binary=root/"package/usr/lib/connect-hub-re/connect-hub"
    openssl(root,"req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Disposable Tunnel CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.pem")
    issue(root,"server",True);issue(root,"client",False)
    for role,peer,endpoint in [
        ("server","client",{"role":"server","listen":"11.79.0.2:19443","peer_ip":"11.79.0.3","target":"127.0.0.1:19090"}),
        ("client","server",{"role":"client","listen":"127.0.0.1:19801","remote":"11.79.0.2:19443","server_name":"server.fixture.invalid"})]:
        folder=root/role;folder.mkdir(mode=0o700)
        for name in (f"{role}.pem",f"{role}.key","ca.pem"):
            shutil.copyfile(root/name,folder/name);(folder/name).chmod(0o600 if name.endswith(".key") else 0o644)
        (folder/"policy.json").write_text(json.dumps({"name":"Disposable fixed service tunnel","endpoint":endpoint,"certificate":f"/fixture/{role}.pem","private_key":f"/fixture/{role}.key","peer_ca":"/fixture/ca.pem","peer_leaf_sha256":pin(root,peer),"max_sessions":4}))
    (root/"server/echo.py").write_text("""import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        print('TARGET_ACCEPTED',flush=True)
        while data:=self.request.recv(4096):self.request.sendall(data)
with socketserver.ThreadingTCPServer(('127.0.0.1',19090),Echo) as service:
    print('TARGET_READY',flush=True)
    service.serve_forever()
""")
    (root/"client/check.py").write_text("""import json, socket, subprocess, sys, time, urllib.error, urllib.request
mode=sys.argv[1]
password='fixture-private-tunnel-password'
base=['/native','--database','/tmp/tunnel-fixture.sqlite']
subprocess.run(base+['create-admin','--username','admin','--password-stdin'],input=(password+'\\n').encode(),check=True,stdout=subprocess.DEVNULL)
origin='http://127.0.0.1:18080'
panel=subprocess.Popen(base+['serve','--bind','127.0.0.1:18080','--origin',origin,'--api-only','--tunnel-policy','/fixture/policy.json'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
cookie=None
def api(path,body=None,expected=200,custom_origin=None):
    headers={'Origin':custom_origin or origin,'Content-Type':'application/json'}
    if cookie:headers['Cookie']=cookie
    request=urllib.request.Request(origin+'/api/v1'+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
    try:
        with urllib.request.urlopen(request,timeout=8) as response:
            assert response.status==expected
            return json.load(response),response.headers
    except urllib.error.HTTPError as error:
        assert error.code==expected,(path,error.code,expected)
        return None,None
try:
    for _ in range(60):
        try:
            if api('/health')[0]['storage']=='ready':break
        except (OSError,urllib.error.URLError):time.sleep(.1)
    else:raise RuntimeError('client panel not ready')
    path='/network/private-tunnel'
    api(path,expected=401)
    _,headers=api('/auth/login',{'username':'admin','password':password})
    cookie=headers['Set-Cookie'].split(';',1)[0]
    assert api(path)[0]['phase']=='stopped'
    api(path,'start',expected=403,custom_origin='http://untrusted.invalid')
    assert api(path,'start')[0]['phase']=='running'
    with socket.create_connection(('127.0.0.1',19801),timeout=10) as stream:
        payload=b'installed native private tunnel proof'
        stream.sendall(payload)
        if mode=='denied':
            try:assert stream.recv(1)==b''
            except (ConnectionResetError,BrokenPipeError):pass
            for _ in range(30):
                status=api(path)[0]
                if status['denied_sessions']>0:break
                time.sleep(.1)
            assert status['denied_sessions']>0 and status['accepted_sessions']==0
        else:
            result=b''
            while len(result)<len(payload):
                block=stream.recv(len(payload)-len(result))
                assert block,'unexpected session close'
                result+=block
            assert result==payload
            for _ in range(30):
                status=api(path)[0]
                if status['sent_bytes']>=len(payload) and status['received_bytes']>=len(payload):break
                time.sleep(.1)
            assert status['accepted_sessions']==1 and status['active_sessions']==1
            assert status['sent_bytes']>=len(payload) and status['received_bytes']>=len(payload)
            assert api(path,'stop')[0]['phase']=='stopped'
            try:assert stream.recv(1)==b''
            except ConnectionResetError:pass
    if mode=='denied':assert api(path,'stop')[0]['phase']=='stopped'
    else:
        try:socket.create_connection(('127.0.0.1',19801),timeout=2).close()
        except OSError:pass
        else:raise AssertionError('stopped tunnel still accepts connections')
    print('Installed independent panel tunnel '+mode+' verified')
finally:
    panel.terminate();panel.wait(timeout=10)
""")
    uid=f"{os.getuid()}:{os.getgid()}"
    def options(role,ip):
        return ["--network",network,"--ip",ip,"--cap-drop","ALL","--security-opt","no-new-privileges","--user",uid,
            "-v",f"{root/role}:/fixture:ro","-v",f"{binary}:/native:ro",image]
    run(["docker","network","create","--internal","--subnet","11.79.0.0/28",network])
    try:
        run(["docker","run","-d","--name",server,*options("server","11.79.0.2"),"bash","-euc",
             "python3 -u /fixture/echo.py & exec /native private-tunnel --policy /fixture/policy.json"])
        for _ in range(60):
            logs=subprocess.check_output(["docker","logs",server],stderr=subprocess.STDOUT)
            if b"Private mTLS tunnel ready." in logs and b"TARGET_READY" in logs:break
            time.sleep(.1)
        else:raise RuntimeError("native server not ready")
        for mode,ip in [("denied","11.79.0.4"),("allowed","11.79.0.3")]:
            run(["docker","run","--rm",*options("client",ip),"python3","/fixture/check.py",mode])
            logs=subprocess.check_output(["docker","logs",server],stderr=subprocess.STDOUT)
            expected=0 if mode=="denied" else 1
            assert logs.count(b"TARGET_ACCEPTED")==expected,"unexpected service contact"
        print("Installed Debian native mTLS tunnel: separate hosts, allowed service bytes, unauthorized peer IP denied, admin lifecycle closed session")
        # Repeat the accepted path on an actual installed systemd service,
        # not a loose native binary. Repack the identical candidate with a
        # higher fixture version to test the optional deployment update guard.
        stage=root/"upgrade-package"
        run(["dpkg-deb","-R",str(package),str(stage)])
        control=stage/"DEBIAN/control"
        version=subprocess.check_output(["dpkg-deb","-f",str(package),"Version"],text=True).strip()
        control.write_text(control.read_text().replace("Version: "+version,"Version: "+version+"+privatefixture"))
        candidate=root/"update.deb"
        run(["dpkg-deb","--root-owner-group","--build",str(stage),str(candidate)])
        repo=Path(__file__).resolve().parents[2]
        run(["docker","run","-d","--name",managed,"--privileged","--cgroupns=private",
             "--network",network,"--ip","11.79.0.3","--tmpfs","/run","--tmpfs","/run/lock",
             "-v",f"{root/'client'}:/fixture:ro","-v",f"{package.parent}:/package:ro",
             "-v",f"{candidate}:/candidate/update.deb:ro",
             "-v",f"{repo/'packaging/debian'}:/packaging:ro",
             "-v",f"{repo/'packaging/tests/package-private-network.py'}:/managed-test.py:ro",image,"/sbin/init"])
        for _ in range(30):
            if subprocess.run(["docker","exec",managed,"systemctl","show","-p","SystemState"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:break
            time.sleep(.5)
        else:raise RuntimeError("managed systemd did not start")
        run(["docker","exec","-e","CONNECT_HUB_RE_DISPOSABLE_CI=1",managed,"python3","/managed-test.py"])
        logs=subprocess.check_output(["docker","logs",server],stderr=subprocess.STDOUT)
        assert logs.count(b"TARGET_ACCEPTED")==3,"managed service did not reach exactly the two expected sessions"
    finally:
        subprocess.run(["docker","rm","-f",managed,server],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(["docker","network","rm",network],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
