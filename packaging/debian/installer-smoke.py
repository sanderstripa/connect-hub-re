"""Run the real first-time installer on a disposable Debian systemd host."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import time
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
subprocess.check_call(["systemctl", "disable", "--now", service])
assert original.read_text() == "original deployment fixture"
print("Debian 13 systemd: real installer, login, persisted restart, and stop succeeded")
