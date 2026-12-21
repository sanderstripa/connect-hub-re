"""Exercise the installed binary and browser files inside Debian 13."""
import http.cookiejar
import json
import os
import pty
import select
import signal
import subprocess
import tempfile
import time
import urllib.request

BINARY = "/usr/lib/connect-hub-re/connect-hub"
WEB = "/usr/share/connect-hub-re/web"
ORIGIN = "http://127.0.0.1:18080"
PASSWORD = b"disposable-ci-test-password"
assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() != 0, "use a dedicated unprivileged user"


def create_admin(db):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(BINARY, [BINARY, "--database", db, "create-admin", "--username", "fixture"])
    try:
        for prompt in [b"Choose administrator password", b"Confirm password"]:
            buf = b""
            deadline = time.monotonic() + 15
            while prompt not in buf:
                if time.monotonic() > deadline:
                    raise RuntimeError(f"administrator prompt missing: {prompt.decode()}")
                if select.select([fd], [], [], 0.2)[0]:
                    buf += os.read(fd, 4096)
            os.write(fd, PASSWORD + b"\n")
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
    finally:
        os.close(fd)


def request(opener, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Origin": ORIGIN, "Content-Type": "application/json"} if data else {}
    return opener.open(urllib.request.Request(ORIGIN + path, data=data, headers=headers), timeout=1).read()


with tempfile.TemporaryDirectory() as work:
    db = os.path.join(work, "test.sqlite")
    create_admin(db)
    for _ in range(2):
        with subprocess.Popen([BINARY, "--database", db, "serve",
                "--bind", "127.0.0.1:18080", "--origin", ORIGIN, "--ui-dir", WEB]) as server:
            try:
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
                for _ in range(50):
                    try:
                        assert json.loads(request(opener, "/api/v1/health"))["product"] == "Connect Hub Rust Edition"
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("installed panel did not start")
                assert b"connect-hub" in request(opener, "/").lower()
                logged_in = json.loads(request(opener, "/api/v1/auth/login",
                    {"username": "fixture", "password": PASSWORD.decode()}))
                assert logged_in["username"] == "fixture"
                assert json.loads(request(opener, "/api/v1/auth/session"))["username"] == "fixture"
            finally:
                server.send_signal(signal.SIGTERM)
                assert server.wait(timeout=10) == 0
print("Debian 13: installed package, private admin, browser assets, login, and restart succeeded")
