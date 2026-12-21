"""Exercise the actual guided installer and its generated HTTPS credentials."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import pty
import re
import select
import ssl
import time
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0
assert Path("/proc/1/comm").read_text().strip() == "systemd"
package = "/package/connect-hub-re_amd64.deb"
bootstrap = os.getenv("CONNECT_HUB_RE_CI_BOOTSTRAP")
if bootstrap:
    command = ["bash", bootstrap]
else:
    digest = hashlib.sha256(Path(package).read_bytes()).hexdigest()
    command = ["bash", "/packaging/install.sh", "--guided", "--package", package, "--sha256", digest]
original = Path("/etc/connect-hub/fixture")
original.parent.mkdir(exist_ok=True)
original.write_text("original installation")
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", command)
transcript = b""
status = None
try:
    for label, reply in [
        ("Включить BBR", b"n"), ("Подкачка в ГиБ", b"0"), ("Установить Fail2ban", b"n"),
        ("Публичный IPv4 или домен", b"127.0.0.1"), ("Порт HTTPS панели", b"18443"),
    ]:
        until = time.monotonic() + (900 if bootstrap and label == "Включить BBR" else 30)
        while label.encode() not in transcript:
            if time.monotonic() > until:
                raise RuntimeError(f"prompt {label} not reached")
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    transcript += os.read(fd, 8192)
                except OSError as error:
                    text = re.sub(r"Пароль: [^\s]+", "Пароль: [redacted]", transcript.decode(errors="replace"))
                    raise RuntimeError(f"installer left before {label}: {text[-4000:]}") from error
        os.write(fd, reply + b"\n")
    until = time.monotonic() + 65
    while time.monotonic() < until:
        result = os.waitpid(pid, os.WNOHANG)
        if result[0]:
            status = os.waitstatus_to_exitcode(result[1])
            break
        if select.select([fd], [], [], 0.2)[0]:
            try:
                try:
                    transcript += os.read(fd, 8192)
                except OSError as error:
                    text = re.sub(r"Пароль: [^\s]+", "Пароль: [redacted]", transcript.decode(errors="replace"))
                    raise RuntimeError(f"installer left before {label}: {text[-4000:]}") from error
            except OSError:
                time.sleep(0.1)
    while select.select([fd], [], [], 0)[0]:
        try:
            more = os.read(fd, 8192)
            if not more:
                break
            transcript += more
        except OSError:
            break
finally:
    os.close(fd)
decoded = transcript.decode(errors="replace")
assert status == 0, re.sub(r"Пароль: [^\s]+", "Пароль: [redacted]", decoded)
username = re.search(r"Логин: (hub-re-[0-9a-f]+)", decoded)[1]
password = re.search(r"Пароль: ([0-9a-f]{48})", decoded)[1]
assert "Адрес панели: https://127.0.0.1:18443" in decoded
assert original.read_text() == "original installation"
context = ssl.create_default_context(cafile="/var/lib/connect-hub-re/tls/cert.pem")
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
origin = "https://127.0.0.1:18443"
request = urllib.request.Request(origin + "/api/v1/auth/login",
    data=json.dumps({"username": username, "password": password}).encode(),
    headers={"Origin": origin, "Content-Type": "application/json"})
with opener.open(request, timeout=5) as response:
    assert json.load(response)["username"] == username
    assert "Secure" in response.headers["Set-Cookie"]
assert json.load(opener.open(origin + "/api/v1/auth/session", timeout=5))["username"] == username
print("Guided Debian install: menus, generated credentials, verified HTTPS, real login and preserved older instance")
