"""Two disposable hosts, native health sender and verified HTTPS receiver."""
import json
import os
from pathlib import Path
import ssl
import selectors
import time
import subprocess
import sys
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
phase=sys.argv[1]
grantfile=Path("/var/tmp/re-ci-node-heartbeat.json")
origin="https://panel.fixture.invalid:18443"
if phase=="sender":
    grant=json.loads(Path("/fixture/node-pair.json").read_text())
    def send(token):
        return subprocess.run(["/node-sender","node-heartbeat","--endpoint",grant["endpoint"],"--token-stdin"],
                              input=(token+"\n").encode(),capture_output=True,timeout=20).returncode
    assert send(grant["token"])!=0,"untrusted CA accepted"
    subprocess.run(["install","-m","0644","/fixture/ca.crt","/usr/local/share/ca-certificates/re-node-fixture.crt"],check=True)
    subprocess.run(["update-ca-certificates"],check=True,stdout=subprocess.DEVNULL)
    assert send("0"*64)!=0,"wrong key accepted"
    # Exercise the actual repeating native process, not two fixture HTTP calls.
    with subprocess.Popen(["/node-sender","node-heartbeat","--endpoint",grant["endpoint"],"--token-stdin","--repeat"],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as child:
        try:
            child.stdin.write((grant["token"]+"\n").encode())
            child.stdin.close()
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout,selectors.EVENT_READ)
                assert selector.select(20),"first heartbeat did not arrive"
                assert child.stdout.readline()==b"Node heartbeat accepted.\n"
                started=time.monotonic()
                assert selector.select(50),"second heartbeat did not arrive"
                assert child.stdout.readline()==b"Node heartbeat accepted.\n"
                assert time.monotonic()-started>=29,"repeated heartbeat interval was too short"
        finally:
            child.terminate()
            child.wait(timeout=10)
    print("Independent node: untrusted certificate and wrong pairing key denied; two repeated native heartbeats accepted")
elif phase=="sender-revoked":
    grant=json.loads(Path("/fixture/node-pair.json").read_text())
    subprocess.run(["install","-m","0644","/fixture/ca.crt","/usr/local/share/ca-certificates/re-node-fixture.crt"],check=True)
    subprocess.run(["update-ca-certificates"],check=True,stdout=subprocess.DEVNULL)
    assert subprocess.run(["/node-sender","node-heartbeat","--endpoint",grant["endpoint"],"--token-stdin"],
                          input=(grant["token"]+"\n").encode(),capture_output=True,timeout=20).returncode!=0
    print("Independent node: revoked key rejected")
else:
    session=Path("/var/tmp/re-ci-node-session")
    saved=json.loads((session if session.exists() else Path("/var/tmp/re-ci-coexist-session")).read_text())
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile="/fixture/ca.crt")))
    def api(path,body=None,expected=200,method=None,headers=None):
        request=urllib.request.Request(origin+"/api/v1"+path,method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Origin":origin,"Content-Type":"application/json","Cookie":saved["cookie"]} if headers is None else headers)
        try:
            with opener.open(request,timeout=8) as resp:
                assert resp.status==expected
                return json.load(resp) if expected!=204 else None
        except urllib.error.HTTPError as error:
            assert error.code==expected,(path,error.code,expected)
    if phase=="prepare":
        node=api("/network/nodes",{"name":"Independent paired fixture","host":"node.fixture.invalid","port":18443},201)
        path="/network/nodes/"+node["id"]
        assert api(path+"/health")["state"]=="unpaired"
        grant=api(path+"/pair",{"lifetime_seconds":600})
        assert api(path+"/health")["state"]=="waiting"
        grant["id"]=node["id"]
        fd=os.open(grantfile,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as stream:json.dump(grant,stream)
    elif phase=="service-wait":
        grant=json.loads(grantfile.read_text())
        path="/network/nodes/"+grant["id"]
        deadline=time.monotonic()+80
        while True:
            health=api(path+"/health")
            if health["state"]=="online" and health["received_at"]>=grant["expires_at"]-600+30:
                break
            assert time.monotonic()<deadline,health["state"]
            time.sleep(2)
        overview=api("/network/nodes/overview")
        assert any(row["node"]["id"]==grant["id"] and row["health"]["state"]=="online" for row in overview)
        assert grant["token"] not in json.dumps(overview)
    elif phase=="verify":
        grant=json.loads(grantfile.read_text())
        path="/network/nodes/"+grant["id"]
        health=api(path+"/health")
        assert health["state"]=="online" and health["received_at"]>=grant["expires_at"]-600+30
        assert health["sample"]["memory"]["total_bytes"]>0 and health["sample"]["uptime_seconds"]>0
        assert grant["token"] not in json.dumps(health)
        api("/dashboard",expected=401,headers={"Authorization":"Bearer "+grant["token"]})
        api(path+"/pair",expected=204,method="DELETE")
        assert api(path+"/health")["state"]=="unpaired"
        api(path,expected=204,method="DELETE")
        assert grant["token"].encode() not in subprocess.check_output(["journalctl","-u","connect-hub-re.service","-u","connect-hub-re-https.service","--no-pager"])
        grantfile.unlink()
        print("Installed Debian node pairing: authenticated actual remote metrics, no admin scope or credential in journal, revocation verified")
    else:raise RuntimeError("invalid fixture phase")
