"""Real worker/systemd lifecycle test, only on an empty disposable CI host."""
import http.cookiejar
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

assert os.environ.get("CONNECT_HUB_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0
kind, binary, core = sys.argv[1:]
assert kind in ("xray", "sudoku", "mtproto")
repo = Path(__file__).resolve().parents[2]
name = "connect-hub-re"
worker = f"{name}-{kind}"
app = Path("/usr/lib") / name
config = Path("/etc") / name
state = Path("/var/lib") / name
units = Path("/etc/systemd/system")
panel_unit = units / f"{name}.service"
worker_unit = units / f"{worker}.service"
panel_drop = units / f"{name}.service.d"
worker_drop = units / f"{worker}.service.d"
password = "disposable-worker-test-password"
origin = "http://127.0.0.1:18080"

def run(*args, **kw):
    return subprocess.run(args, check=True, text=True, **kw)

def systemctl(*args):
    return run("systemctl", *args, capture_output=True).stdout.strip()

def copy(src, dest, mode):
    shutil.copyfile(src, dest)
    os.chmod(dest, mode)

def secret_file(path, data):
    path.write_text(data)
    path.chmod(0o600)

def pid(unit):
    return int(systemctl("show", "-p", "MainPID", "--value", unit))

def login():
    global opener
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    return request("/api/v1/auth/login", {"username":"fixture","password":password})

def request(path, data=None, method=None):
    raw = json.dumps(data).encode() if data is not None else None
    headers = {"Origin":origin}
    if raw is not None:
        headers["Content-Type"]="application/json"
    req = urllib.request.Request(origin+path, raw, headers, method=method)
    with opener.open(req, timeout=130) as result:
        result = result.read()
        return json.loads(result) if result else None

def wait_for(fn, label, timeout=100):
    deadline = time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            if fn():
                return
        except (OSError, ValueError, urllib.error.HTTPError):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"timeout: {label}")

# Do not overwrite any real installation or pre-existing account.
for p in (app, config, state, panel_unit, worker_unit, panel_drop, worker_drop,
          Path("/var/lib")/worker, Path("/run")/worker):
    assert not p.exists() and not p.is_symlink(), f"already exists: {p}"
for account in (name, worker):
    assert subprocess.run(["getent","passwd",account],stdout=subprocess.DEVNULL).returncode != 0
    assert subprocess.run(["getent","group",account],stdout=subprocess.DEVNULL).returncode != 0

created_accounts=[]
try:
    for account in (name, worker):
        run("useradd","--system","--user-group","--no-create-home","--shell","/usr/sbin/nologin",account)
        created_accounts.append(account)
    app.mkdir(mode=0o755)
    config.mkdir(mode=0o755)
    state.mkdir(mode=0o700)
    run("chown",f"{name}:{name}",str(state))
    copy(binary, app/"connect-hub", 0o755)
    copy(core, app/kind, 0o755)
    copy(repo/"packaging/debian/connect-hub-re.service",panel_unit,0o644)
    copy(repo/f"packaging/debian/{worker}.service",worker_unit,0o644)
    panel_drop.mkdir()
    (panel_drop/"fixture.conf").write_text("[Service]\nExecStart=\nExecStart=/usr/lib/connect-hub-re/connect-hub serve --api-only"+(" --allow-sudoku-wildcard" if kind=="sudoku" else "")+"\n")
    worker_drop.mkdir()
    (worker_drop/"fixture.conf").write_text("[Service]\nPrivateNetwork=yes\n")
    flag={"xray":"XRAY","sudoku":"SUDOKU","mtproto":"MTPROTO"}[kind]
    binflag="TELEMT" if kind=="mtproto" else flag
    secret_file(config/"environment",f"CONNECT_HUB_BIND=127.0.0.1:18080\nCONNECT_HUB_ORIGIN={origin}\nCONNECT_HUB_{binflag}_BINARY={app/kind}\nCONNECT_HUB_{flag}_WORKER=true\n")
    args="--allow-sudoku-wildcard" if kind=="sudoku" else ""
    secret_file(config/f"primary-{kind}",f"ENGINE_BINARY={app/kind}\nENGINE_ARGS={args}\n")
    run("runuser","-u",name,"--",str(app/"connect-hub"),"--database",str(state/"connect-hub.sqlite"),
        "create-admin","--username","fixture","--password-stdin",input=password+"\n")
    systemctl("daemon-reload")
    systemctl("start",worker)
    systemctl("start",name)
    wait_for(lambda: login().get("username")=="fixture","panel login")
    path=f"/api/v1/runtime/{kind}"
    observed=request(path)
    assert observed["phase"]=="stopped", f"initial worker status: {observed}"
    idle_command=["runuser","-u",name,"--",str(app/"connect-hub"),"check-primary-worker",kind,"--binary",str(app/kind)]
    if kind=="sudoku": idle_command.append("--allow-sudoku-wildcard")
    run(*idle_command)
    if kind=="xray":
        protocol,listen,settings,credentials="socks","127.0.0.1",{},{"username":"fixture","password":"fixture-password"}
    elif kind=="sudoku":
        keys=request(path+"/keys",{},method="POST")
        protocol,listen,settings,credentials="sudoku","::",{"master_public_key":keys["master_public_key"],"httpmask":{"mode":"off"}},{"key":keys["client_private_key"]}
    else:
        key=request(path+"/secret",{},method="POST")
        protocol,listen,settings,credentials="mtproto","127.0.0.1",{"fake_tls_domain":"example.test"},{"secret":key["secret"]}
    record=request("/api/v1/connections",{"name":"fixture","protocol":protocol,"listen":listen,"port":24443,"enabled":True,"settings":settings})
    fixture_client=request(f'/api/v1/connections/{record["id"]}/clients',{"name":"fixture","enabled":True,"credentials":credentials})
    timed_id=None
    if kind=="mtproto":
        # A live timed credential must survive a worker-only restart on the
        # same kernel boot. Use a comfortably future expiry for slow CI.
        secret=request(path+"/secret",{},method="POST")
        timed=request(f'/api/v1/connections/{record["id"]}/clients',{"name":"timed","enabled":True,"expires_at":int(time.time())+600,"credentials":{"secret":secret["secret"]}})
        timed_id=timed["id"]
    assert request(path,"validate")["phase"]=="stopped"
    assert request(path,"start")["phase"]=="running"
    assert subprocess.run(idle_command,capture_output=True).returncode!=0, "active worker passed idle check"
    previous=pid(worker)
    assert previous>0
    systemctl("restart",name)
    wait_for(lambda: login().get("username")=="fixture","restarted panel login")
    assert pid(worker)==previous
    assert request(path)["phase"]=="running"
    # The panel may not mutate the active generation or its credentials.
    try:
        request(f'/api/v1/connections/{record["id"]}',method="DELETE")
    except urllib.error.HTTPError as error:
        assert error.code==409
    else:
        raise AssertionError("active record was deleted")
    systemctl("stop",worker)
    systemctl("restart",name)
    wait_for(lambda: login().get("username")=="fixture","panel with unavailable worker")
    assert request(path)["phase"]=="failed"
    systemctl("start",worker)
    wait_for(lambda: request(path)["phase"]=="running","committed worker intent restored")
    assert pid(worker)!=previous
    if timed_id is not None:
        assert timed_id in {row["client_id"] for row in request(path+"/users")}, "timed user lost during same-boot worker restart"
    # Crash only the supervising worker; systemd owns its cgroup.
    previous=pid(worker)
    assert previous > 1
    os.kill(previous, signal.SIGKILL)
    wait_for(lambda: pid(worker)!=previous and pid(worker)>0 and request(path)["phase"]=="running","bounded crash recovery")
    if timed_id is not None:
        assert timed_id in {row["client_id"] for row in request(path+"/users")}, "timed user lost during crash recovery"
    assert request(path,"stop")["phase"]=="stopped"
    # The preceding fault injection deliberately consumed three starts in
    # two minutes. An operator reset separates it from the explicit-stop test;
    # the production unit retains its original bounded restart policy.
    systemctl("reset-failed",worker)
    systemctl("restart",worker)
    wait_for(lambda: request(path)["phase"]=="stopped","explicit stop remains stopped")
    assert not (Path("/var/lib")/worker/"intent.json").exists()
    # Simulate an offline database change made by the operator. The worker
    # remains independent of panel restarts, but must stop a stale generation
    # once a reachable panel has read the changed authoritative state.
    assert request(path,"start")["phase"]=="running"
    systemctl("stop",name)
    run("runuser","-u",name,"--","python3","-c",
        "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); r=c.execute('UPDATE clients SET enabled=0 WHERE id=?',(sys.argv[2],)); assert r.rowcount==1; c.commit(); c.close()",
        str(state/"connect-hub.sqlite"),fixture_client["id"])
    systemctl("start",name)
    wait_for(lambda: login().get("username")=="fixture","panel after offline data change")
    def generation_rejected():
        status=request(path)
        return status["phase"]=="failed" and "differs from committed generation" in (status.get("message") or "") and not (Path("/var/lib")/worker/"intent.json").exists()
    wait_for(generation_rejected,"stale worker generation rejected")
    systemctl("restart",worker)
    wait_for(lambda: request(path)["phase"]=="stopped","revoked generation remains stopped after restart")
    print(f"{kind}: actual systemd ownership, panel restart, worker restart, crash recovery, explicit stop and offline revocation reconciliation verified")
except Exception:
    subprocess.run(["journalctl","-u",name,"-u",worker,"--no-pager","-n","100"],check=False)
    raise
finally:
    for unit in (name, worker):
        subprocess.run(["systemctl","stop",unit],check=False)
    for p in (panel_unit,worker_unit):
        p.unlink(missing_ok=True)
    for p in (panel_drop,worker_drop,app,config,state,Path("/var/lib")/worker):
        if p.is_dir():
            shutil.rmtree(p)
    subprocess.run(["systemctl","daemon-reload"],check=False)
    for account in reversed(created_accounts):
        subprocess.run(["userdel",account],check=False)
