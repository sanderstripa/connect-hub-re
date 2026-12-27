"""Simultaneous real controllers, scoped configuration and isolated failure.
Run ONLY on an empty disposable root CI host; each core has its own netns.
"""
import http.cookiejar
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_DISPOSABLE_CI") == "1" and os.geteuid() == 0
binary, *cores = sys.argv[1:]
kinds = ("xray", "sudoku", "mtproto")
assert len(cores) == len(kinds)
repo = Path(__file__).resolve().parents[2]
name = "connect-hub-re"
app, config, state = (Path(root)/name for root in ("/usr/lib", "/etc", "/var/lib"))
accounts = [name, *(f"{name}-{kind}" for kind in kinds)]
units = Path("/etc/systemd/system")
files = [units/f"{account}.service" for account in accounts]
drops = [units/f"{account}.service.d" for account in accounts]
state_dirs = [Path("/var/lib")/account for account in accounts]
origin = "http://127.0.0.1:18080"
password = "disposable-independence-fixture"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def run(*args, **kw):
    return subprocess.run(args, check=True, text=True, **kw)
def ctl(*args):
    return run("systemctl", *args, capture_output=True).stdout.strip()
def pid(kind):
    return int(ctl("show","-p","MainPID","--value",f"{name}-{kind}"))
def request(path, data=None, method=None):
    raw = json.dumps(data).encode() if data is not None else None
    headers = {"Origin":origin}
    if raw is not None: headers["Content-Type"]="application/json"
    with opener.open(urllib.request.Request(origin+path, raw, headers, method=method),timeout=130) as result:
        body = result.read()
        return json.loads(body) if body else None
def wait_for(fn, label, timeout=100):
    end = time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            if fn(): return
        except (OSError,ValueError,urllib.error.HTTPError): pass
        time.sleep(.5)
    raise RuntimeError(f"timeout: {label}")
def write(path, data, mode=0o600):
    path.write_text(data)
    path.chmod(mode)
def copy(src,dst,mode):
    shutil.copyfile(src,dst)
    dst.chmod(mode)
def runtime(kind, action=None):
    return request(f"/api/v1/runtime/{kind}",action)
def assert_running(*targets):
    for kind in targets:
        assert runtime(kind)["phase"]=="running", kind

for p in (app,config,*state_dirs,*files,*drops,*(Path("/run")/a for a in accounts)):
    assert not p.exists() and not p.is_symlink(), f"refusing existing {p}"
for account in accounts:
    for database in ("passwd","group"):
        assert subprocess.run(["getent",database,account],stdout=subprocess.DEVNULL).returncode != 0
created = []
try:
    for account in accounts:
        run("useradd","--system","--user-group","--no-create-home","--shell","/usr/sbin/nologin",account)
        created.append(account)
    app.mkdir(mode=0o755)
    config.mkdir(mode=0o755)
    state.mkdir(mode=0o700)
    run("chown",f"{name}:{name}",str(state))
    copy(binary,app/"connect-hub",0o755)
    settings = f"CONNECT_HUB_BIND=127.0.0.1:18080\nCONNECT_HUB_ORIGIN={origin}\nCONNECT_HUB_ALLOW_SUDOKU_WILDCARD=true\n"
    copy(repo/"packaging/debian/connect-hub-re.service",files[0],0o644)
    drops[0].mkdir()
    write(drops[0]/"fixture.conf","[Service]\nExecStart=\nExecStart=/usr/lib/connect-hub-re/connect-hub serve --api-only\n",0o644)
    for index,(kind,core) in enumerate(zip(kinds,cores),1):
        flag=kind.upper()
        binflag="TELEMT" if kind=="mtproto" else flag
        if kind=="xray":
            copy(core,app/"xray-real",0o755)
            write(app/kind,'''#!/usr/bin/python3
import json,os,sys
args=sys.argv[1:]
if "run" in args and "-test" not in args and "-config" in args:
    with open(args[args.index("-config")+1]) as source:
        configuration=json.load(source)
    if any(u.get("id")=="1fedcd9e-f468-4964-b413-5412282124b2" for i in configuration.get("inbounds",[]) for u in i.get("settings",{}).get("users",[])):
        sys.exit(1)
real="/usr/lib/connect-hub-re/xray-real"
os.execv(real,[real,*args])
''',0o755)
        else:
            copy(core,app/kind,0o755)
        copy(repo/f"packaging/debian/{accounts[index]}.service",files[index],0o644)
        drops[index].mkdir()
        write(drops[index]/"fixture.conf","[Service]\nPrivateNetwork=yes\n",0o644)
        args="--allow-sudoku-wildcard" if kind=="sudoku" else ""
        write(config/f"primary-{kind}",f"ENGINE_BINARY={app/kind}\nENGINE_ARGS={args}\n")
        settings+=f"CONNECT_HUB_{binflag}_BINARY={app/kind}\nCONNECT_HUB_{flag}_WORKER=true\n"
    write(config/"environment",settings)
    run("runuser","-u",name,"--",str(app/"connect-hub"),"--database",str(state/"connect-hub.sqlite"),"create-admin","--username","fixture","--password-stdin",input=password+"\n")
    ctl("daemon-reload")
    ctl("start",*accounts[1:])
    ctl("start",name)
    wait_for(lambda:request("/api/v1/auth/login",{"username":"fixture","password":password})["username"]=="fixture","panel login")
    sudoku=request("/api/v1/runtime/sudoku/keys",{})
    telemt=request("/api/v1/runtime/mtproto/secret",{})
    definitions={
      "xray":("vless","127.0.0.1",24443,{"transport":{"network":"xhttp","path":"/test","mode":"packet-up"}},{"id":"93640058-3f65-43d9-820f-668c361d3055"}),
      "sudoku":("sudoku","::",24444,{"master_public_key":sudoku["master_public_key"],"httpmask":{"mode":"off"}},{"key":sudoku["client_private_key"]}),
      "mtproto":("mtproto","127.0.0.1",24445,{"fake_tls_domain":"example.test"},{"secret":telemt["secret"]}),
    }
    records={}
    for kind,(protocol,listen,port,options,credentials) in definitions.items():
        draft={"name":kind,"protocol":protocol,"listen":listen,"port":port,"enabled":True,"settings":options}
        record=request("/api/v1/connections",draft)
        client=request(f'/api/v1/connections/{record["id"]}/clients',{"name":"fixture","enabled":True,"credentials":credentials,**({"quota_bytes":2_000_000_000} if kind in ("sudoku","mtproto") else {})})
        records[kind]=(record,client,draft,credentials)
        assert runtime(kind,"validate")["phase"]=="stopped"
    xray_record=records["xray"][0]
    extra=request(f'/api/v1/connections/{xray_record["id"]}/clients',{"name":"other fixture","enabled":True,"credentials":{"id":"a8bc446e-08c4-436d-812b-46791f168a76"}})
    for kind in kinds:
        assert runtime(kind,"start")["phase"]=="running"
    assert_running(*kinds)
    sudoku_users=request("/api/v1/runtime/sudoku/users")["users"]
    assert any(row["name"]==records["sudoku"][1]["id"] and row["limit"]==2_000_000_000 for row in sudoku_users), sudoku_users
    inventory=request("/api/v1/network/ports")
    observed={row["owner"]:row for row in inventory["dedicated_workers"]}
    for kind in kinds:
        worker=observed[kind+"_account"]
        assert worker["available"] and worker["same_namespace_as_panel"] is False
        sockets=[row for table in ("tcp4","tcp6") for row in (worker[table] or [])]
        assert any(row["port"]==definitions[kind][2] for row in sockets), kind
    before={kind:pid(kind) for kind in kinds}
    # Crash only one supervisor. The other process groups must stay running.
    assert before["sudoku"] > 1
    os.kill(before["sudoku"], signal.SIGKILL)
    assert_running("xray","mtproto")
    wait_for(lambda:pid("sudoku")>0 and pid("sudoku")!=before["sudoku"] and runtime("sudoku")["phase"]=="running","Sudoku crash recovery")
    assert pid("xray")==before["xray"] and pid("mtproto")==before["mtproto"]
    # Stop one core; edits for that stopped scope are allowed, while edits
    # to the other two active scopes must produce HTTP 409.
    assert runtime("xray","stop")["phase"]=="stopped"
    for kind in ("mtproto","sudoku"):
        record,client,_,_=records[kind]
        try:
            request(f'/api/v1/connections/{record["id"]}/clients/{client["id"]}',method="DELETE")
            raise AssertionError(f"active {kind} credential was deleted")
        except urllib.error.HTTPError as error:
            assert error.code==409
    record,client,draft,credentials=records["xray"]
    request(f'/api/v1/connections/{record["id"]}/clients/{client["id"]}',{"name":"updated fixture","enabled":True,"credentials":credentials},method="PUT")
    # Bind the actual candidate port inside Xray's network namespace from an
    # unrelated UID. Reject before committing an intent. The other cores and
    # panel remain untouched. Remove the fixture and activate normally.
    blocker=subprocess.Popen(["nsenter","--target",str(pid("xray")),"--net","python3","-u","-c",
        "import socket,time; s=socket.socket(); s.bind(('127.0.0.1',24443)); s.listen(); print('ready',flush=True); time.sleep(60)"],
        stdout=subprocess.PIPE,text=True)
    try:
        assert blocker.stdout.readline().strip()=="ready"
        try:
            runtime("xray","start")
            raise AssertionError("occupied port was accepted")
        except urllib.error.HTTPError as error:
            assert error.code==409
            assert b"observed conflicting" in error.read()
        assert not (Path("/var/lib")/f"{name}-xray"/"intent.json").exists()
        assert_running("sudoku","mtproto")
    finally:
        blocker.terminate()
        blocker.wait(timeout=10)
    assert runtime("xray","start")["phase"]=="running"
    assert_running(*kinds)
    assert pid("xray")==before["xray"] and pid("mtproto")==before["mtproto"]
    apply_path=f'/api/v1/connections/{xray_record["id"]}/clients/apply'
    # Valid candidate that the synthetic wrapper rejects only on real start.
    # Previous generation must resume; the added record remains disabled.
    failed=request(apply_path,{"client_id":None,"draft":{"name":"failed fixture","enabled":True,"credentials":{"id":"1fedcd9e-f468-4964-b413-5412282124b2"}}})
    assert failed["rolled_back"] and not failed["saved_enabled"] and not failed["restart_needed"], failed
    assert request(f'/api/v1/connections/{xray_record["id"]}/clients/{failed["client_id"]}')["enabled"] is False
    assert_running(*kinds)
    # Successful create followed by credential replacement while active.
    added=request(apply_path,{"client_id":None,"draft":{"name":"live add","enabled":True,"credentials":{"id":"dce210b5-706e-4495-8dae-31a73422d0ac"}}})
    assert added["saved_enabled"] and not added["rolled_back"] and not added["restart_needed"], added
    changed=request(apply_path,{"client_id":added["client_id"],"draft":{"name":"live replace","enabled":True,"credentials":{"id":"bc4d681a-655d-4ed1-ba71-e4461ad587ce"}}})
    assert changed["client_id"]==added["client_id"] and changed["saved_enabled"] and not changed["restart_needed"], changed
    updated=request(f'/api/v1/connections/{xray_record["id"]}/clients/{changed["client_id"]}')
    assert updated["credentials"]["id"]=="bc4d681a-655d-4ed1-ba71-e4461ad587ce"
    result=request(f'/api/v1/connections/{xray_record["id"]}/clients/{changed["client_id"]}/revoke',{})
    assert result["restarted"] and not result["restart_needed"],result
    assert_running(*kinds)
    # A running listener replacement checks the new port before interrupting
    # its old generation. The unchanged old listener and DB must be retained
    # when an unrelated process holds the proposed new listener.
    listener_path=f'/api/v1/connections/{xray_record["id"]}'
    replacement=dict(draft,port=24446,name="updated listener")
    blocker=subprocess.Popen(["nsenter","--target",str(pid("xray")),"--net","python3","-u","-c",
        "import socket,time; s=socket.socket(); s.bind(('127.0.0.1',24446)); s.listen(); print('ready',flush=True); time.sleep(60)"],
        stdout=subprocess.PIPE,text=True)
    try:
        assert blocker.stdout.readline().strip()=="ready"
        try:
            request(listener_path+"/apply",replacement)
            raise AssertionError("running listener replacement accepted an occupied port")
        except urllib.error.HTTPError as error:
            assert error.code==409 and b"observed conflicting" in error.read()
        assert request(listener_path)["port"]==24443
        assert_running(*kinds)
    finally:
        blocker.terminate()
        blocker.wait(timeout=10)
    applied=request(listener_path+"/apply",replacement)
    assert not applied["restart_needed"] and applied["runtime"]["phase"]=="running",applied
    assert request(listener_path)["port"]==24446
    assert_running(*kinds)
    first=records["xray"][1]
    result=request(f'/api/v1/connections/{xray_record["id"]}/clients/{first["id"]}/revoke',{})
    assert result["client_id"]==first["id"] and result["restarted"] and not result["restart_needed"], result
    assert request(f'/api/v1/connections/{xray_record["id"]}/clients/{first["id"]}')["enabled"] is False
    assert_running(*kinds)
    assert pid("mtproto")==before["mtproto"]
    result=request(f'/api/v1/connections/{xray_record["id"]}/clients/{extra["id"]}/revoke',{})
    assert not result["restarted"] and result["restart_needed"] and result["runtime"]["phase"]=="stopped", result
    assert not (Path("/var/lib")/f"{name}-xray"/"intent.json").exists()
    assert_running("sudoku","mtproto")
    for kind in kinds: assert runtime(kind,"stop")["phase"]=="stopped"
    # Retain exact checkpoint location across explicit managed restarts.
    assert (Path("/var/lib")/f"{name}-sudoku"/f'listener-{records["sudoku"][0]["id"]}'/"server.config.json").is_file()
    for kind in ("sudoku","mtproto"):
        assert runtime(kind,"start")["phase"]=="running"
        assert runtime(kind,"stop")["phase"]=="stopped"
    # A second listener uses its own native configuration and quota directory.
    other_sudoku=request("/api/v1/runtime/sudoku/keys",{})
    other_mtproto=request("/api/v1/runtime/mtproto/secret",{})
    additional={}
    for kind,port,listen,opts,credentials in (
        ("sudoku",24454,"::",{"master_public_key":other_sudoku["master_public_key"],"httpmask":{"mode":"off"}},{"key":other_sudoku["client_private_key"]}),
        ("mtproto",24455,"127.0.0.1",{"fake_tls_domain":"example.test"},{"secret":other_mtproto["secret"]}),
    ):
        r=request("/api/v1/connections",{"name":kind+" second","protocol":kind,"listen":listen,"port":port,"enabled":True,"settings":opts})
        c=request(f'/api/v1/connections/{r["id"]}/clients',{"name":"second","enabled":True,"credentials":credentials,"quota_bytes":1_000_000_000})
        assert runtime(kind,"start")["active_connections"]==2
        assert (Path("/var/lib")/f"{name}-{kind}"/f'listener-{r["id"]}').is_dir()
        assert runtime(kind,"stop")["phase"]=="stopped"
        additional[kind]=(r,c)
    # Keep both Sudoku listeners active during expiry recovery below.
    # A timed Sudoku key is removed by a supervised process deadline,
    # including existing traffic, without an operator-requested restart.
    sudoku_record=records["sudoku"][0]
    timed_key=request(f'/api/v1/connections/{sudoku_record["id"]}/sudoku-device-key',
        {"master_private_key":sudoku["master_private_key"]})["client_private_key"]
    expiry=int(time.time())+15
    timed=request(f'/api/v1/connections/{sudoku_record["id"]}/clients',
        {"name":"expiry fixture","enabled":True,"expires_at":expiry,"credentials":{"key":timed_key}})
    assert runtime("sudoku","start")["active_connections"]==2
    assert any(row["name"]==timed["id"] for row in request("/api/v1/runtime/sudoku/users")["users"])
    wait_for(lambda:runtime("sudoku")["phase"]=="running" and runtime("sudoku")["active_connections"]==2 and
        all(row["name"]!=timed["id"] for row in request("/api/v1/runtime/sudoku/users")["users"]),
        "Sudoku deadline removes only the expired device",timeout=35)
    assert any(row["name"]==records["sudoku"][1]["id"] for row in request("/api/v1/runtime/sudoku/users")["users"])
    assert runtime("sudoku","stop")["phase"]=="stopped"
    print("Three actual cores: simultaneous XHTTP/Sudoku/MTProto listeners, independent failure recovery, scoped edits and explicit stop verified.")
except Exception:
    run("journalctl", "--no-pager", "-n", "200", *(item for account in accounts for item in ("-u",account)))
    raise
finally:
    for account in accounts:
        subprocess.run(["systemctl","stop",account],check=False)
    for p in files: p.unlink(missing_ok=True)
    for p in (*drops,app,config,*state_dirs):
        if p.is_dir(): shutil.rmtree(p)
    subprocess.run(["systemctl","daemon-reload"],check=False)
    for account in reversed(created): subprocess.run(["userdel",account],check=False)
