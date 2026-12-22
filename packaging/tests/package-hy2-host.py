"""Root-configured managed Hysteria2 on a disposable installed Debian service."""
import hashlib
import http.cookiejar
import json
import os
import pty
import select
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0
assert Path("/proc/1/comm").read_text().strip() == "systemd"
origin = "http://127.0.0.1:18080"
prefix = origin + "/api/v1"
host = "hy2.fixture.invalid"
service = "connect-hub-re.service"
phase = sys.argv[1]
assert phase in {"prepare", "verify", "upgrade", "rollback", "verify-final"}
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
)
def api(path, body=None, method=None, status=200):
    req = urllib.request.Request(prefix + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Origin": origin, "Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=30) as resp:
            assert resp.status == status
            return json.load(resp) if resp.status != 204 else None
    except urllib.error.HTTPError as error:
        if error.code != status:
            raise RuntimeError(f"unexpected {path} response: {error.code}, expected {status}") from None
        return None

def ready():
    for _ in range(50):
        try:
            if api("/health")["storage"] == "ready":
                break
        except OSError:
            time.sleep(.2)
    else:
        raise RuntimeError("installed panel is not ready")
    assert api("/auth/login", {"username":"fixture", "password":"disposable-ci-test-password"})["username"] == "fixture"

def command(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)

def create(listen, name):
    connection = api("/connections", {
        "name":"Hysteria2 fixture", "protocol":"hysteria2", "listen":listen,
        "port":24443, "enabled":True, "settings":{"sni":name,"udp_enabled":True,"max_connections":32}}, status=201)
    credentials = api("/runtime/hy2/credentials", {}, method="POST")
    client = api(f"/connections/{connection['id']}/clients", {
        "name":"Fixture device","enabled":True,"credentials":credentials}, status=201)
    return connection["id"], client["id"]

policy_path=Path("/var/tmp/re-hy2-policy.json")
stored_profile=Path("/var/tmp/re-hy2-profile")
dropin=Path("/etc/systemd/system/connect-hub-re.service.d/40-managed-hy2.conf")
managed=Path("/etc/connect-hub-re/hy2")
current=Path("/var/lib/connect-hub-re-recovery/current-package")
setup="/usr/lib/connect-hub-re/setup-hy2-engine.sh"
updater="/usr/lib/connect-hub-re/update.sh"
def service_pid():
    return subprocess.check_output(["systemctl","show","-p","MainPID","--value",service]).strip()

def install_hy2(answer, key="/fixture/server.key", success=False):
    pid,fd=pty.fork()
    if pid==0:
        os.execv(setup,[setup,"--policy",str(policy_path),"--certificate","/fixture/fullchain.pem",
            "--key",key,"--engine-archive","/fixture/shoes.tar.gz"])
    try:
        log=b""
        deadline=time.monotonic()+35
        while b"ENABLE:" not in log:
            if time.monotonic()>deadline: raise RuntimeError("Hysteria2 setup confirmation not seen")
            if select.select([fd],[],[],.2)[0]:
                try: log+=os.read(fd,4096)
                except OSError:
                    raise RuntimeError(f"Hysteria2 setup failed before confirmation: {log[-1600:].decode(errors='replace')}") from None
        os.write(fd,answer+b"\n")
        deadline=time.monotonic()+55
        while time.monotonic()<deadline:
            result=os.waitpid(pid,os.WNOHANG)
            if result[0]:
                code=os.waitstatus_to_exitcode(result[1])
                if (code==0)!=success:
                    raise RuntimeError(f"unexpected Hysteria2 setup status {code}: {log[-1600:].decode(errors='replace')}")
                return code
            if select.select([fd],[],[],.2)[0]:
                try: log+=os.read(fd,4096)
                except OSError: time.sleep(.1)
        raise RuntimeError("Hysteria2 setup did not exit")
    finally: os.close(fd)

def unchanged_setup(pid, env):
    assert service_pid()==pid and pid!=b"0"
    assert Path("/etc/connect-hub-re/environment").read_bytes()==env
    assert not managed.exists() and not dropin.exists() and not Path("/usr/lib/connect-hub-re/shoes").exists()

def fingerprint():
    return [hashlib.sha256(p.read_bytes()).digest() for p in
        [managed/"publication.json",managed/"server.pem",managed/"server.key",Path("/usr/lib/connect-hub-re/shoes"),dropin]]

def installed_version():
    return subprocess.check_output(["dpkg-query","-W","-f=${Version}","connect-hub-re"]).strip()

def start_existing():
    ready()
    rows=api("/connections")
    records=[r for r in rows if r["protocol"]=="hysteria2"]
    assert len(records)==1
    conn=records[0]["id"]
    members=api(f"/connections/{conn}/clients")
    assert len(members)==1
    result=api(f"/connections/{conn}/clients/{members[0]['id']}/hy2-profile",{"server_host":host,"local_port":19801})
    assert result["link"]==stored_profile.read_text()
    assert api("/runtime/hy2")["phase"]=="stopped"
    assert api("/runtime/hy2","start")["phase"]=="running"

def update_to(path, expected):
    checksum=hashlib.sha256(Path(path).read_bytes()).hexdigest()
    result=subprocess.run([updater,"--package",path,"--sha256",checksum],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,timeout=140)
    if result.returncode != expected:
        raise RuntimeError(f"managed update returned {result.returncode}: {result.stdout[-1600:].decode(errors='replace')}")
    return result.returncode

if phase == "prepare":
    command("systemctl", "start", service)
    ready()
    policy_path.write_text(json.dumps({"listen":"11.78.1.2:24443","sni":host,
        "destinations":["11.78.1.3:19443","11.78.1.3:19444"],"peers":["11.78.1.3"]}))
    policy_path.chmod(0o600)
    env=Path("/etc/connect-hub-re/environment").read_bytes()
    pid=service_pid()
    assert install_hy2(b"CANCEL")!=0
    unchanged_setup(pid,env)
    # No trust yet: reject setup before restarting or changing panel configuration.
    assert install_hy2(b"ENABLE")!=0
    unchanged_setup(pid,env)
    command("install", "-m", "0644", "/fixture/ca.crt", "/usr/local/share/ca-certificates/re-hy2-fixture.crt")
    command("update-ca-certificates")
    mismatch=Path("/var/tmp/re-hy2-mismatch.key")
    command("openssl","genpkey","-algorithm","ED25519","-out",str(mismatch))
    mismatch.chmod(0o600)
    assert install_hy2(b"ENABLE",str(mismatch))!=0
    unchanged_setup(pid,env)
    mismatch.unlink()
    assert install_hy2(b"ENABLE",success=True)==0
    assert service_pid()!=pid
    assert dropin.read_text()=="[Service]\n# Managed Hysteria2: exact bidirectional address allowlist; default deny remains.\nIPAddressAllow=11.78.1.3/32\n"
    ready()
    assert api("/runtime/hy2")["phase"] == "stopped"
    conn, client = create("11.78.1.2", host)
    profile = f"/connections/{conn}/clients/{client}/hy2-profile"
    api(profile, {"server_host":"wrong.fixture.invalid","local_port":19801}, status=400)
    api(f"/connections/{conn}", method="DELETE", status=204)
    extra, extra_client = create("0.0.0.0", host)
    api("/runtime/hy2", "start", status=409)
    api(f"/connections/{extra}/clients/{extra_client}/hy2-profile",
        {"server_host":host,"local_port":19801}, status=400)
    api(f"/connections/{extra}", method="DELETE", status=204)
    conn, client = create("11.78.1.2", host)
    profile = f"/connections/{conn}/clients/{client}/hy2-profile"
    assert api("/runtime/hy2", "validate")["phase"] == "stopped"
    assert api("/runtime/hy2", "start")["phase"] == "running"
    result = api(profile, {"server_host":host,"local_port":19801})
    out = Path("/var/tmp/re-hy2-profile")
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd,"w") as f: f.write(result["link"])
    print("Installed Debian managed Hysteria2: root terminal setup, cancellation, untrusted certificate, mismatched key and wildcard rejected")
elif phase in {"upgrade","rollback"}:
    ready()
    assert api("/runtime/hy2")["phase"]=="stopped"
    before=fingerprint()
    pointer=current.read_bytes()
    version=installed_version()
    if phase=="upgrade":
        # Unexpected on-disk drop-in content must be refused without a service stop.
        original=dropin.read_bytes()
        pid=service_pid()
        try:
            dropin.write_bytes(original+b"# unexpected fixture change\n")
            assert update_to("/package/fixture-hy2-next.deb",1)!=0
            assert service_pid()==pid and current.read_bytes()==pointer and installed_version()==version
        finally: dropin.write_bytes(original)
        assert update_to("/package/fixture-hy2-next.deb",0)==0
        assert installed_version()!=version and current.read_bytes()!=pointer
        print("Installed Debian managed Hysteria2: exact policy and private TLS files retained by verified package upgrade")
    else:
        assert update_to("/package/fixture-hy2-broken.deb",1)!=0
        assert installed_version()==version and current.read_bytes()==pointer
        print("Installed Debian managed Hysteria2: startup failure restored exact prior package and archive pointer")
    assert fingerprint()==before
    start_existing()
else:
    ready()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        rows = api("/runtime/hy2/users")
        if len(rows) == 1 and rows[0]["upload_bytes"] > 0 and rows[0]["download_bytes"] > 0:
            break
        time.sleep(.2)
    else:
        raise RuntimeError("managed Hysteria2 did not report real per-client bytes")
    assert api("/runtime/hy2", "stop")["phase"] == "stopped"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("11.78.1.2",24443))
    if phase=="verify-final":
        stored_profile.unlink()
        policy_path.unlink()
    print("Installed Debian managed Hysteria2: real client counters and listener shutdown verified")
