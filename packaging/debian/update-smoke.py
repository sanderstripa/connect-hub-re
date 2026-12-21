"""Prove upgrade and automatic rollback on a disposable Debian systemd host."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert Path("/proc/1/comm").read_text().strip() == "systemd"
service = "connect-hub-re.service"
base = Path("/var/lib/connect-hub-re")
old_package = Path("/package/fixture-before.deb")
new_package = Path("/package/connect-hub-re_amd64.deb")
bad_package = Path("/package/fixture-broken.deb")
env = Path("/etc/connect-hub-re/environment")
old_data = base / "connect-hub.sqlite"
origin = "http://127.0.0.1:18080"


def checksum(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def update(package, rollback, digest=None):
    return subprocess.run(["bash", "/packaging/update.sh", "--package", str(package),
        "--sha256", digest or checksum(package), "--rollback-package", str(rollback),
        "--rollback-sha256", checksum(rollback)], text=True, capture_output=True, timeout=100)


def request(opener, path, body=None):
    headers = {"Origin": origin, "Content-Type": "application/json"} if body else {}
    data = json.dumps(body).encode() if body else None
    return json.load(opener.open(urllib.request.Request(origin + path, data=data, headers=headers), timeout=3))


def session():
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    assert request(opener, "/api/v1/auth/login",
        {"username": "fixture", "password": "disposable-ci-test-password"})["username"] == "fixture"
    return opener


def version(package):
    return subprocess.check_output(["dpkg-deb", "-f", package, "Version"], text=True).strip()


subprocess.check_call(["systemctl", "enable", "--now", service])
subprocess.check_call(["curl", "--retry", "5", "--retry-connrefused", "-fsS", origin + "/api/v1/health"])
opener = session()
entry = request(opener, "/api/v1/network/nodes",
    {"name": "retained fixture", "host": "retained.invalid", "port": 443})
assert "CONNECT_HUB_DATABASE" not in env.read_text()
before = env.read_bytes()
rejected = update(new_package, old_package, "0" * 64)
assert rejected.returncode != 0
assert env.read_bytes() == before
assert request(opener, "/api/v1/network/nodes") == [entry]

successful = update(new_package, old_package)
assert successful.returncode == 0, (successful.stdout, successful.stderr)
active_line = next(line for line in env.read_text().splitlines() if line.startswith("CONNECT_HUB_DATABASE="))
new_data = Path(active_line.split("=", 1)[1])
assert new_data != old_data and new_data.is_file()
assert request(session(), "/api/v1/network/nodes") == [entry]
with sqlite3.connect(f"file:{old_data}?mode=ro", uri=True) as db:
    assert db.execute("SELECT id FROM network_nodes").fetchone()[0] == entry["id"]

saved_env = env.read_bytes()
failed = update(bad_package, new_package)
assert failed.returncode == 1, (failed.stdout, failed.stderr)
assert "Предыдущая версия снова отвечает" in failed.stderr, failed.stderr
assert env.read_bytes() == saved_env
assert subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "connect-hub-re"], text=True) == version(new_package)
assert request(session(), "/api/v1/network/nodes") == [entry]
assert Path("/etc/connect-hub/fixture").read_text() == "original deployment fixture"
print("Debian 13 systemd: checksum rejection, retained-data upgrade, forced-start failure and automatic rollback succeeded")
