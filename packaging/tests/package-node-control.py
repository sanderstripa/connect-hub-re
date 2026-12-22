"""Disposable installed coordinator and independent native node-control agent."""
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
phase=sys.argv[1]
grantfile=Path("/var/tmp/re-ci-node-control.json")
origin="https://panel.fixture.invalid:18443"
if phase=="agent":
    import pwd
    import pty
    import select
    import tempfile
    import runpy
    # Use the actual installed service, with its normal IPAddressDeny=any
    # sandbox; only the approved coordinator gets a host-specific allowance.
    runpy.run_path("/packaging/installer-smoke.py")
    grant=json.loads(Path("/fixture/node-control.json").read_text())
    service="connect-hub-re.service"
    subprocess.run(["systemctl","stop",service],check=True)
    identity=pwd.getpwnam("connect-hub-re")
    root=Path("/etc/connect-hub-re/private-network");root.mkdir(mode=0o750)
    os.chown(root,0,identity.pw_gid)
    def run(args,**kw):
        subprocess.run(args,cwd=root,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**kw)
    run(["install","-m","0644","/fixture/ca.crt","/usr/local/share/ca-certificates/re-control-fixture.crt"])
    run(["update-ca-certificates"])
    with tempfile.TemporaryDirectory() as work:
        work=Path(work)
        def openssl(args):
            subprocess.run(["openssl",*args],cwd=work,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        openssl(["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Disposable Tunnel Identity","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.pem"])
        openssl(["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=Disposable Client","-keyout","client.key","-out","client.csr"])
        (work/"client.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        openssl(["x509","-req","-days","1","-in","client.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-extfile","client.ext","-out","client.pem"])
        for src,dst in [("ca.pem","tunnel-ca.pem"),("client.pem","tunnel.pem"),("client.key","tunnel.key")]:
            (root/dst).write_bytes((work/src).read_bytes())
    (root/"agent.token").write_text(grant["token"]+"\n")
    selected_id="d1310000-0000-4000-8000-000000000001"
    hidden_id="d1310000-0000-4000-8000-000000000002"
    (root/"agent.json").write_text(json.dumps({"endpoint":grant["endpoint"],"token_file":str(root/"agent.token"),"engine":"private-tunnel","allow_changes":True,"coordinator_ip":"11.78.0.2","inventory":{"mode":"selected","ids":[selected_id]}}))
    # No real destination is contacted by start/stop; the separate two-host
    # mTLS fixture independently proves the transport's data path.
    (root/"tunnel.json").write_text(json.dumps({"name":"Remote lifecycle fixture","endpoint":{"role":"client","listen":"127.0.0.1:19818","remote":"127.0.0.1:19918","server_name":"server.fixture.invalid"},"certificate":str(root/"tunnel.pem"),"private_key":str(root/"tunnel.key"),"peer_ca":str(root/"tunnel-ca.pem"),"peer_leaf_sha256":"a"*64,"max_sessions":4}))
    for file in root.iterdir():
        secret=file.name in ("tunnel.key","agent.token")
        os.chown(file,identity.pw_uid if secret else 0,identity.pw_gid)
        file.chmod(0o600 if secret else 0o640)
    db="/var/lib/connect-hub-re/connect-hub.sqlite"
    fixture="""import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
    for cid,name,port in [(sys.argv[2],"Selected fixture",19001),(sys.argv[3],"Hidden fixture",19002)]:
        db.execute("INSERT INTO connections(id,name,protocol,listen,port,enabled,settings,created_at,updated_at) VALUES(?,?, 'vless','127.0.0.1',?,0,?,1,1)",(cid,name,port,'{"private":"DO-NOT-TRANSFER"}'))
    db.execute("INSERT INTO clients(id,connection_id,name,enabled,credentials,created_at,updated_at) VALUES(?,?, 'Private fixture identity',1,?,1,1)",("d1310000-0000-4000-8000-000000000003",sys.argv[2],'{"key":"DO-NOT-TRANSFER"}'))
"""
    run(["runuser","-u","connect-hub-re","--","python3","-c",fixture,db,selected_id,hidden_id])
    installer="/usr/lib/connect-hub-re/setup-private-network.sh"
    def configure(answer,success):
        pid,fd=pty.fork()
        if pid==0:os.execv(installer,[installer,"--enable"])
        output=b""
        try:
            end=time.monotonic()+15
            while b"ENABLE:" not in output:
                assert time.monotonic()<end,"managed setup prompt missing"
                if select.select([fd],[],[],.2)[0]:output+=os.read(fd,4096)
            os.write(fd,answer+b"\n")
            while time.monotonic()<end:
                status=os.waitpid(pid,os.WNOHANG)
                if status[0]:
                    assert (os.waitstatus_to_exitcode(status[1])==0)==success,output[-1200:]
                    return
                if select.select([fd],[],[],.2)[0]:
                    try:output+=os.read(fd,4096)
                    except OSError:time.sleep(.1)
            raise RuntimeError("managed setup did not exit")
        finally:os.close(fd)
    dropin=Path("/etc/systemd/system/connect-hub-re.service.d/60-private-network.conf")
    configure(b"CANCEL",False);assert not dropin.exists()
    configure(b"ENABLE",True)
    content=dropin.read_text()
    assert "IPAddressAllow=11.78.0.2/32\n" in content and "IPAddressDeny=" not in content and "CONNECT_HUB_MANAGED_NETWORK=true" in content
    subprocess.run(["systemctl","start",service],check=True)
    assert subprocess.check_output(["systemctl","show","-p","DropInPaths","--value",service],text=True).strip()==str(dropin)
    print("Installed Debian managed private network: explicit root confirmation, fixed policy and pinned coordinator address; original network restrictions retained")
elif phase in ("probe-running","probe-stopped"):
    running=phase=="probe-running"
    try:
        with socket.create_connection(("127.0.0.1",19818),timeout=2):pass
    except OSError:
        assert not running,"remote start failed to open the approved listener"
    else:
        assert running,"remote stop left the approved listener open"
    marker=Path("/run/connect-hub-re-network/active")
    assert marker.exists()==running,"managed activity marker did not match real listener"
    if not running:
        grant=json.loads(Path("/fixture/node-control.json").read_text())
        assert grant["token"].encode() not in subprocess.check_output(["journalctl","-u","connect-hub-re.service","--no-pager"])
    print("Independent node: approved local tunnel listener "+("running" if running else "stopped"))
else:
    saved=json.loads(Path("/var/tmp/re-ci-coexist-session").read_text())
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile="/fixture/ca.crt")))
    def api(path,body=None,expected=200,method=None,headers=None):
        request=urllib.request.Request(origin+"/api/v1"+path,method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Origin":origin,"Content-Type":"application/json","Cookie":saved["cookie"]} if headers is None else headers)
        try:
            with opener.open(request,timeout=8) as response:
                assert response.status==expected
                return json.load(response) if expected!=204 else None
        except urllib.error.HTTPError as error:
            assert error.code==expected,(path,error.code,expected)
    def wait_result(path,expected):
        deadline=time.monotonic()+70
        while time.monotonic()<deadline:
            state=api(path)
            if state["job_state"]=="completed":
                assert state["result"]=={"outcome":"ok","phase":expected,"active":0},state["result"]
                return state
            assert state["job_state"] not in ("unknown","expired"),state["job_state"]
            time.sleep(2)
        raise RuntimeError("remote node did not acknowledge operation")
    if phase=="prepare":
        node=api("/network/nodes",{"name":"Independent control agent","host":"independent.fixture.invalid","port":18443},201)
        base="/network/nodes/"+node["id"]
        heartbeat=api(base+"/pair",{"lifetime_seconds":600})
        path=base+"/control"
        grant=api(path,{"engine":"private-tunnel","allow_changes":True,"allow_inventory":True,"lifetime_seconds":600})
        # Health capability cannot claim node-control jobs or administer panel.
        api(path+"/poll",{"ack":None},expected=401,headers={"Authorization":"Bearer "+heartbeat["token"],"Content-Type":"application/json"})
        grant["id"]=node["id"]
        fd=os.open(grantfile,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as stream:json.dump(grant,stream)
    else:
        grant=json.loads(grantfile.read_text())
        base="/network/nodes/"+grant["id"]
        path=base+"/control"
        if phase=="queue-start":
            assert api(path+"/jobs","start")["job_state"]=="queued"
        elif phase=="await-start":
            observed=wait_result(path,"running")
            assert observed["inventory_received_at"]>0
            assert observed["inventory"]=={"kind":"selected","entries":[{"id":"d1310000-0000-4000-8000-000000000001","name":"Selected fixture","protocol":"vless","listen":"127.0.0.1","port":19001,"enabled":False,"clients":1}],"missing_selected":0,"truncated":False}
            assert all(value not in json.dumps(observed) for value in ("DO-NOT-TRANSFER","Private fixture identity","Hidden fixture"))
            print("Installed Debian node inventory: selected connection and actual client count synchronized, settings and credentials absent")
        elif phase=="stop":
            assert api(path+"/jobs","stop")["job_state"]=="queued"
            wait_result(path,"stopped")
        elif phase=="revoke":
            api(path,expected=204,method="DELETE")
            api(path+"/poll",{"ack":None},expected=401,headers={"Authorization":"Bearer "+grant["token"],"Content-Type":"application/json"})
            api(base,expected=204,method="DELETE")
            assert grant["token"].encode() not in subprocess.check_output(["journalctl","-u","connect-hub-re.service","-u","connect-hub-re-https.service","--no-pager"])
            grantfile.unlink()
            print("Installed Debian node control: separate health/control capabilities, remote start/stop acknowledgment, revocation and no credential journal")
        else:raise RuntimeError("unknown fixture phase")
