"""Root-configured managed Hysteria2 on a disposable installed Debian service."""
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

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0
assert Path("/proc/1/comm").read_text().strip() == "systemd"
origin = "http://127.0.0.1:18080"
prefix = origin + "/api/v1"
host = "hy2.fixture.invalid"
service = "connect-hub-re.service"
phase = sys.argv[1]
assert phase in {"prepare", "verify"}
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

if phase == "prepare":
    command("systemctl", "stop", service)
    # All assets and policy are installed as root, only the unprivileged service
    # can read the group-restricted dedicated key. No host firewall changes.
    command("install", "-d", "-m", "0750", "-g", "connect-hub-re", "/etc/connect-hub-re/hy2")
    command("install", "-m", "0755", "/fixture/shoes", "/usr/lib/connect-hub-re/shoes")
    command("install", "-m", "0640", "-g", "connect-hub-re", "/fixture/server.key", "/etc/connect-hub-re/hy2/server.key")
    command("install", "-m", "0644", "/fixture/fullchain.pem", "/etc/connect-hub-re/hy2/server.pem")
    policy = Path("/etc/connect-hub-re/hy2/publication.json")
    policy.write_text(json.dumps({"listen":"11.78.1.2:24443","sni":host,
        "destinations":["11.78.1.3:19443","11.78.1.3:19444"]}))
    policy.chmod(0o644)
    env = Path("/etc/connect-hub-re/environment")
    with env.open("a") as f: f.write("CONNECT_HUB_HY2_MANAGED=true\n")
    # Keep default IPAddressDeny=any. Add only the isolated fixture client's IP.
    dropin = Path("/etc/systemd/system/connect-hub-re.service.d/40-hy2-fixture.conf")
    dropin.parent.mkdir(exist_ok=True)
    dropin.write_text("[Service]\nIPAddressAllow=11.78.1.3/32\n")
    command("systemctl", "daemon-reload")
    command("systemctl", "start", service)
    ready()
    assert api("/runtime/hy2")["phase"] == "stopped"
    conn, client = create("11.78.1.2", host)
    profile = f"/connections/{conn}/clients/{client}/hy2-profile"
    # No trust yet: reject actual launch + export, and leave the listener absent.
    api("/runtime/hy2", "start", status=409)
    api(profile, {"server_host":host,"local_port":19801}, status=400)
    command("install", "-m", "0644", "/fixture/ca.crt", "/usr/local/share/ca-certificates/re-hy2-fixture.crt")
    command("update-ca-certificates")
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
    print("Installed Debian managed Hysteria2: root policy, trusted hostname, wildcard and untrusted certificate rejected")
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
    Path("/var/tmp/re-hy2-profile").unlink()
    print("Installed Debian managed Hysteria2: real client counters and listener shutdown verified")
