"""Run the real first-time installer on a disposable Debian systemd host."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import pty
import select
import sqlite3
import stat
import subprocess
import termios
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0
assert Path("/proc/1/comm").read_text().strip() == "systemd"
installer = "/packaging/install.sh"
package = os.getenv("CONNECT_HUB_RE_CI_PACKAGE", "/package/connect-hub-re_amd64.deb")
digest = hashlib.sha256(Path(package).read_bytes()).hexdigest()
original = Path("/etc/connect-hub/fixture")
original.parent.mkdir(exist_ok=True)
original.write_text("original deployment fixture")
credential = b"disposable-ci-test-password"
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", installer, "--package", package, "--sha256", digest, "--admin", "fixture"])
try:
    output = b""
    for prompt in [b"Choose administrator password", b"Confirm password"]:
        deadline = time.monotonic() + 35
        while prompt not in output:
            if time.monotonic() > deadline:
                raise RuntimeError(f"prompt {prompt!r} did not arrive: {output[-1800:]!r}")
            if select.select([fd], [], [], 0.2)[0]:
                output += os.read(fd, 8192)
        os.write(fd, credential + b"\n")
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        status = os.waitpid(pid, os.WNOHANG)
        if status[0]:
            assert os.waitstatus_to_exitcode(status[1]) == 0, output[-2400:]
            break
        if select.select([fd], [], [], 0.2)[0]:
            try:
                output += os.read(fd, 8192)
            except OSError:
                time.sleep(0.1)
    else:
        raise RuntimeError("installer did not exit")
finally:
    os.close(fd)

service = "connect-hub-re.service"
assert original.read_text() == "original deployment fixture"
subprocess.check_call(["systemctl", "is-enabled", "--quiet", service])
assert not Path("/var/lib/connect-hub-re.swap").exists()
assert not Path("/etc/sysctl.d/91-connect-hub-re-bbr.conf").exists()
assert not Path("/etc/fail2ban/jail.d/91-connect-hub-re-sshd.local").exists()
if Path("/usr/lib/systemd/system/connect-hub-re-security.timer").exists():
    subprocess.check_call(["systemctl", "is-enabled", "--quiet", "connect-hub-re-security.timer"])
    assert subprocess.run(["systemctl","is-active","--quiet","connect-hub-re-guard.service"]).returncode != 0
    assert subprocess.run(["systemctl","is-enabled","--quiet","connect-hub-re-guard.service"]).returncode != 0
origin = "http://127.0.0.1:18080"
for _ in range(2):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    for _ in range(50):
        try:
            assert json.load(opener.open(origin + "/api/v1/health", timeout=1))["storage"] == "ready"
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("service not healthy")
    payload = json.dumps({"username": "fixture", "password": credential.decode()}).encode()
    login = urllib.request.Request(origin + "/api/v1/auth/login", data=payload,
        headers={"Origin": origin, "Content-Type": "application/json"})
    assert json.load(opener.open(login, timeout=1))["username"] == "fixture"
    assert b"connect-hub" in opener.open(origin + "/", timeout=1).read().lower()
    subprocess.check_call(["systemctl", "restart", service])
if os.getenv("CONNECT_HUB_RE_CI_TEST_APT_PLAN") == "1":
    import runpy
    runpy.run_path("/packaging/apt-plan-smoke.py")["apt_plan_fixture"](opener, origin)
if os.getenv("CONNECT_HUB_RE_CI_TEST_BACKUP") == "1":
    timer = "connect-hub-re-backup.timer"
    backup_service = "connect-hub-re-backup.service"
    assert subprocess.run(["systemctl", "is-enabled", "--quiet", timer]).returncode != 0
    assert subprocess.run(["systemctl", "is-active", "--quiet", timer]).returncode != 0
    subprocess.check_call(["systemd-analyze", "verify", timer, backup_service])
    for _ in range(50):
        try:
            assert json.load(opener.open(origin + "/api/v1/health", timeout=1))["storage"] == "ready"
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("live service did not return before the backup")
    marker = urllib.request.Request(origin + "/api/v1/network/nodes",
        data=json.dumps({"name": "Snapshot fixture", "host": "snapshot.fixture.invalid", "port": 443}).encode(),
        headers={"Origin": origin, "Content-Type": "application/json"})
    with opener.open(marker, timeout=5) as response:
        marker_id = json.load(response)["id"]
    # First create a private snapshot through the Settings API on the clean
    # installation, before the disabled-by-default timer has ever run.
    live_settings=json.load(opener.open(origin+"/api/v1/settings/panel",timeout=5))
    assert live_settings["storage_backend"]=="SQLite" and live_settings["origin"]==origin,live_settings
    assert "password" not in json.dumps(live_settings)
    endpoint=origin+"/api/v1/settings/backups"
    previous=json.load(opener.open(endpoint,timeout=5))
    assert previous["state"]=="available" and previous["can_create"] and not previous["entries"],previous
    vault=Path("/var/lib/connect-hub-re/backups")

    def backup_request(request_origin=origin,body=b"null",session=opener,expected=200):
        req=urllib.request.Request(endpoint,data=body,headers={"Origin":request_origin,"Content-Type":"application/json"})
        try:
            result=json.load(session.open(req,timeout=30))
            assert expected==200
            return result
        except urllib.error.HTTPError as error:
            assert error.code==expected,(error.code,error.read())
            return None

    unauth=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for protected in (origin+"/api/v1/settings/panel",endpoint):
        try:
            unauth.open(protected,timeout=5)
            raise AssertionError("unauthenticated settings read")
        except urllib.error.HTTPError as error:
            assert error.code==401
    assert backup_request(session=unauth,expected=401) is None
    assert backup_request(request_origin="https://unrelated.invalid",expected=403) is None
    assert backup_request(body=b'{"path":"/tmp/forbidden-backup.sqlite"}',expected=422) is None
    assert not list(vault.glob("connect-hub-re-*.sqlite"))
    created=backup_request()
    assert created["state"]=="available" and len(created["entries"])==1,created
    row=created["entries"][0]
    web_snapshot=vault/row["filename"]
    assert stat.S_IMODE(vault.stat().st_mode)==0o700
    assert stat.S_IMODE(web_snapshot.stat().st_mode)==0o600 and web_snapshot.stat().st_size==row["bytes"]
    with sqlite3.connect(f"{web_snapshot.as_uri()}?mode=ro",uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]==0
        assert db.execute("SELECT COUNT(*) FROM network_nodes WHERE id=?",(marker_id,)).fetchone()[0]==1
    web_digest=hashlib.sha256(web_snapshot.read_bytes()).digest()
    assert json.load(opener.open(origin + "/api/v1/auth/session",timeout=5))["username"]=="fixture"
    assert not Path("/tmp/forbidden-backup.sqlite").exists()
    print("Installed Debian settings: authenticated live panel parameters, first private web-created snapshot with verified contents, cross-origin and arbitrary path denied, live session retained")

    # Run the opted-in one-shot on the same live database, using the same
    # lock and private directory. Verify it retains the existing web snapshot.
    subprocess.check_call(["systemctl", "start", backup_service])
    snapshots = list(vault.glob("connect-hub-re-*.sqlite"))
    assert len(snapshots) == 2 and web_snapshot in snapshots
    assert hashlib.sha256(web_snapshot.read_bytes()).digest()==web_digest
    updated=json.load(opener.open(endpoint,timeout=5))
    assert len(updated["entries"])==2 and updated["can_create"],updated
    snapshot = next(path for path in snapshots if path!=web_snapshot)
    assert stat.S_IMODE(vault.stat().st_mode) == 0o700
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    with sqlite3.connect(f"{snapshot.as_uri()}?mode=ro", uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM network_nodes WHERE id=?", (marker_id,)).fetchone()[0] == 1
    snapshot_digest = hashlib.sha256(snapshot.read_bytes()).digest()
    binary = "/usr/lib/connect-hub-re/connect-hub"
    restored = vault / "restore-drill.sqlite"
    service_user = ["runuser", "-u", "connect-hub-re", "--"]
    subprocess.check_call([*service_user, binary, "--database", str(restored), "restore-db", "--source", str(snapshot)])
    assert hashlib.sha256(snapshot.read_bytes()).digest() == snapshot_digest
    recovery_origin = "http://127.0.0.1:18081"
    exercise = subprocess.Popen([*service_user, binary, "--database", str(restored),
        "serve", "--bind", "127.0.0.1:18081", "--origin", recovery_origin, "--api-only"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # Keep the original and restored HTTP cookies isolated despite both
        # instances listening on the same host with different ports.
        recovered = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        for _ in range(50):
            try:
                assert json.load(recovered.open(recovery_origin + "/api/v1/health", timeout=1))["storage"] == "ready"
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("restored service did not start")
        login = urllib.request.Request(recovery_origin + "/api/v1/auth/login", data=payload,
            headers={"Origin": recovery_origin, "Content-Type": "application/json"})
        assert json.load(recovered.open(login, timeout=5))["username"] == "fixture"
        nodes = json.load(recovered.open(recovery_origin + "/api/v1/network/nodes", timeout=5))
        assert any(node["id"] == marker_id for node in nodes)
        assert json.load(opener.open(origin + "/api/v1/auth/session", timeout=5))["username"] == "fixture"
    finally:
        exercise.terminate()
        try:
            exercise.wait(timeout=10)
        except subprocess.TimeoutExpired:
            exercise.kill()
            exercise.wait(timeout=5)
    print("Installed Debian managed backup: timer disabled by default, private online snapshot, fresh restore and login; live service unchanged")

if os.getenv("CONNECT_HUB_RE_CI_TEST_RECOVERY") == "1":
    old_session = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    for _ in range(50):
        try:
            assert json.load(old_session.open(origin + "/api/v1/health", timeout=1))["storage"] == "ready"
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("live service did not return before local recovery")
    headers = {"Origin": origin, "Content-Type": "application/json"}
    login_url = origin + "/api/v1/auth/login"
    assert json.load(old_session.open(urllib.request.Request(
        login_url, data=payload, headers=headers), timeout=5))["username"] == "fixture"
    running_pid = subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", service])
    replacement = b"separate-disposable-local-recovery-credential"
    child, terminal = pty.fork()
    if child == 0:
        os.execvp("runuser", ["runuser", "-u", "connect-hub-re", "--",
            "/usr/lib/connect-hub-re/connect-hub",
            "--database", "/var/lib/connect-hub-re/connect-hub.sqlite",
            "recover-admin", "--username", "fixture"])
    try:
        log = b""
        for label in [b"New administrator password", b"Confirm password"]:
            limit = time.monotonic() + 15
            while label not in log and time.monotonic() < limit:
                if select.select([terminal], [], [], 0.2)[0]:
                    log += os.read(terminal, 8192)
            assert label in log, "local recovery prompt did not arrive"
            while termios.tcgetattr(terminal)[3] & termios.ECHO:
                assert time.monotonic() < limit, "local recovery terminal did not disable echo"
                time.sleep(0.01)
            os.write(terminal, replacement + b"\n")
        limit = time.monotonic() + 15
        status = None
        while time.monotonic() < limit:
            if select.select([terminal], [], [], 0.2)[0]:
                try:
                    log += os.read(terminal, 8192)
                except OSError:
                    pass
            ended = os.waitpid(child, os.WNOHANG)
            if ended[0]:
                status = os.waitstatus_to_exitcode(ended[1])
                break
        if status is None:
            os.kill(child, 9)
            os.waitpid(child, 0)
        assert status == 0, "local administrator recovery failed"
        assert replacement not in log, "local recovery echoed the credential"
    finally:
        os.close(terminal)
    assert subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", service]) == running_pid
    for get in [
        lambda: old_session.open(origin + "/api/v1/auth/session", timeout=5),
        lambda: urllib.request.urlopen(urllib.request.Request(
            login_url, data=payload, headers=headers), timeout=5),
    ]:
        try:
            with get():
                raise AssertionError("an old session or credential remained usable")
        except urllib.error.HTTPError as error:
            assert error.code == 401
    request = urllib.request.Request(login_url, headers=headers, data=json.dumps(
        {"username": "fixture", "password": replacement.decode()}).encode())
    assert json.load(urllib.request.urlopen(request, timeout=5))["username"] == "fixture"
    print("Installed Debian local administrator recovery: no echo, old login and session denied, new login works, no restart")

subprocess.check_call(["systemctl", "disable", "--now", service])
assert original.read_text() == "original deployment fixture"
print(f"Native {subprocess.check_output(['dpkg', '--print-architecture'], text=True).strip()} systemd: real installer, login, persisted restart, and stop succeeded")

# Exercise only the isolated candidate provisioning transaction (not protocol
# traffic). The fixture executable is intentionally inert; the actual core
# lifecycle and data path have separate tests.
if os.getenv("CONNECT_HUB_RE_CI_TEST_PRIMARY_SETUP") == "1":
    app = Path("/usr/lib/connect-hub-re")
    envfile = Path("/etc/connect-hub-re/environment")
    helper = app / "setup-primary-worker.sh"
    before = envfile.read_bytes()
    source = Path("/usr/bin/true").resolve(strict=True)
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    assert subprocess.run([helper, "xray", source, "0"*64]).returncode != 0
    assert envfile.read_bytes() == before and not (app/"xray").exists()
    assert subprocess.run([helper, "sudoku", source, digest]).returncode != 0
    assert envfile.read_bytes() == before and not (app/"sudoku").exists()
    for kind, core, args in (("xray","xray",[]), ("sudoku","sudoku",["--allow-sudoku-wildcard"]), ("mtproto","telemt",[])):
        subprocess.check_call([helper, kind, source, digest, *args])
        unit = f"connect-hub-re-{kind}.service"
        subprocess.check_call(["systemctl", "is-enabled", "--quiet", unit])
        subprocess.check_call(["systemctl", "is-active", "--quiet", unit])
        assert subprocess.run(["systemctl", "is-active", "--quiet", service]).returncode != 0
        assert hashlib.sha256((app/core).read_bytes()).hexdigest() == digest
        assert not (Path("/var/lib")/f"connect-hub-re-{kind}"/"intent.json").exists()
        current = envfile.read_bytes()
        assert subprocess.run([helper, kind, source, digest, *args]).returncode != 0
        assert envfile.read_bytes() == current
    subprocess.check_call(["systemctl", "reset-failed", service])
    subprocess.check_call(["systemctl", "start", service])
    for _ in range(50):
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            assert json.load(opener.open(urllib.request.Request(origin+"/api/v1/auth/login", data=json.dumps({"username":"fixture","password":credential.decode()}).encode(), headers={"Origin":origin,"Content-Type":"application/json"}), timeout=1))["username"] == "fixture"
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("panel with all three dedicated workers did not start")
    for kind in ("xray","sudoku","mtproto"):
        status = json.load(opener.open(origin+f"/api/v1/runtime/{kind}", timeout=5))
        assert status["phase"] == "stopped" and status["active_connections"] == 0, status
    subprocess.check_call(["systemctl", "stop", service])
    for kind in ("xray","sudoku","mtproto"):
        subprocess.check_call(["systemctl", "disable", "--now", f"connect-hub-re-{kind}.service"])
    print("All three candidate worker installations verified; checksum and duplicate rejection, independent idle services, and authenticated panel status")
