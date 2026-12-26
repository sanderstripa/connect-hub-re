"""Prove upgrade and automatic rollback on a disposable supported systemd host."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import sqlite3
import stat
import re
import subprocess
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert Path("/proc/1/comm").read_text().strip() == "systemd"
service = "connect-hub-re.service"
base = Path("/var/lib/connect-hub-re")
primary_test = os.getenv("CONNECT_HUB_RE_CI_TEST_PRIMARY_UPDATE") == "1"
old_package = Path("/package/fixture-primary-before.deb" if primary_test else "/package/fixture-before.deb")
new_package = Path(os.getenv("CONNECT_HUB_RE_CI_PACKAGE", "/package/connect-hub-re_amd64.deb"))
bad_package = Path("/package/fixture-broken.deb")
env = Path("/etc/connect-hub-re/environment")
old_data = base / "connect-hub.sqlite"
origin = "http://127.0.0.1:18080"
vault = Path("/var/lib/connect-hub-re-recovery")
pointer = vault / "current-package"
updater = Path("/usr/lib/connect-hub-re/update.sh")


def checksum(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def update(package, rollback=None, digest=None):
    args = ["bash", str(updater), "--package", str(package), "--sha256", digest or checksum(package)]
    if rollback:
        args += ["--rollback-package", str(rollback), "--rollback-sha256", checksum(rollback)]
    return subprocess.run(args, text=True, capture_output=True, timeout=100)


def verify_archive(package):
    assert stat.S_IMODE(vault.stat().st_mode) == 0o700 and vault.stat().st_uid == 0
    assert stat.S_IMODE(pointer.stat().st_mode) == 0o600 and pointer.stat().st_uid == 0
    name, digest = pointer.read_text().split()
    assert re.fullmatch(r"(install|update)\.[A-Za-z0-9]{8}", name)
    archive = vault / name / "next.deb"
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600 and archive.stat().st_uid == 0
    assert digest == checksum(archive) == checksum(package)
    assert subprocess.run(["runuser", "-u", "connect-hub-re", "--", "test", "-r", str(archive)]).returncode != 0
    return pointer.read_bytes()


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


if primary_test:
    source = Path("/usr/bin/true").resolve(strict=True)
    for kind, args in (("xray",[]),("sudoku",["--allow-sudoku-wildcard"]),("mtproto",[])):
        subprocess.check_call(["/usr/lib/connect-hub-re/setup-primary-worker.sh",kind,source,checksum(source),*args])
subprocess.check_call(["systemctl", "enable", "--now", service])
subprocess.check_call(["curl", "--retry", "5", "--retry-connrefused", "-fsS", origin + "/api/v1/health"])
opener = session()
def verify_primary(opener):
    if not primary_test:
        return
    assert not Path("/etc/connect-hub-re/primary-maintenance").exists()
    for kind in ("xray","sudoku","mtproto"):
        status = request(opener, f"/api/v1/runtime/{kind}")
        assert status["phase"] == "stopped" and status["active_connections"] == 0, status
        assert not (Path("/var/lib")/f"connect-hub-re-{kind}"/"intent.json").exists()
        subprocess.check_call(["systemctl","is-enabled","--quiet",f"connect-hub-re-{kind}"])
        subprocess.check_call(["systemctl","is-active","--quiet",f"connect-hub-re-{kind}"])

verify_primary(opener)
if primary_test:
    marker=Path("/etc/connect-hub-re/primary-maintenance")
    marker.touch(mode=0o600)
    try:
        try:
            request(opener,"/api/v1/network/nodes")
            raise AssertionError("maintenance did not block panel API")
        except urllib.error.HTTPError as error:
            assert error.code == 503
        assert request(opener,"/api/v1/health")["storage"]=="ready"
        assert update(new_package).returncode != 0
    finally:
        marker.unlink()
    verify_primary(opener)

entry = request(opener, "/api/v1/network/nodes",
    {"name": "retained fixture", "host": "retained.invalid", "port": 443})
assert "CONNECT_HUB_DATABASE" not in env.read_text()
before = env.read_bytes()
original_pointer = verify_archive(old_package)
rejected = update(new_package, digest="0" * 64)
assert rejected.returncode != 0
assert env.read_bytes() == before
assert request(opener, "/api/v1/network/nodes") == [entry]
assert pointer.read_bytes() == original_pointer
# Invalid pointer and a valid-looking pointer with a wrong digest cannot
# stop the working service or select an arbitrary file.
for invalid in (b"../outside " + b"a"*64 + b"\n",
                original_pointer.split()[0]+b" "+b"0"*64+b"\n"):
    pointer.write_bytes(invalid)
    try:
        refused = update(new_package)
        assert refused.returncode != 0
        assert env.read_bytes() == before and request(opener, "/api/v1/network/nodes") == [entry]
    finally:
        pointer.write_bytes(original_pointer)
assert verify_archive(old_package) == original_pointer
saved_pointer = pointer.with_name("fixture-pointer")
pointer.rename(saved_pointer)
pointer.symlink_to(saved_pointer)
try:
    refused = update(new_package)
    assert refused.returncode != 0
    assert env.read_bytes() == before and request(opener, "/api/v1/network/nodes") == [entry]
finally:
    pointer.unlink()
    saved_pointer.rename(pointer)
refused = update(new_package, new_package)
assert refused.returncode != 0 and env.read_bytes() == before
assert request(opener, "/api/v1/network/nodes") == [entry]

successful = update(new_package)
assert successful.returncode == 0, (successful.stdout, successful.stderr)
active_line = next(line for line in env.read_text().splitlines() if line.startswith("CONNECT_HUB_DATABASE="))
new_data = Path(active_line.split("=", 1)[1])
assert new_data != old_data and new_data.is_file()
assert request(session(), "/api/v1/network/nodes") == [entry]
verify_primary(session())
with sqlite3.connect(f"file:{old_data}?mode=ro", uri=True) as db:
    assert db.execute("SELECT id FROM network_nodes").fetchone()[0] == entry["id"]

saved_env = env.read_bytes()
new_pointer = verify_archive(new_package)
assert new_pointer != original_pointer
assert checksum(vault / original_pointer.decode().split()[0] / "next.deb") == checksum(old_package)
failed = update(bad_package)
assert failed.returncode == 1, (failed.stdout, failed.stderr)
assert "Предыдущая версия снова отвечает" in failed.stderr, failed.stderr
assert env.read_bytes() == saved_env
assert subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "connect-hub-re"], text=True) == version(new_package)
assert request(session(), "/api/v1/network/nodes") == [entry]
verify_primary(session())
assert verify_archive(new_package) == new_pointer
print("Installed Debian package cache: root-only exact archive, invalid pointer refusal, implicit rollback and retained prior package verified")
assert Path("/etc/connect-hub/fixture").read_text() == "original deployment fixture"
print(f"Native {subprocess.check_output(['dpkg', '--print-architecture'], text=True).strip()} systemd: checksum rejection, retained-data upgrade, forced-start failure and automatic rollback succeeded")
