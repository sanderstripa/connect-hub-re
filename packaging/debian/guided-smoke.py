"""Exercise the actual guided installer and its generated HTTPS credentials."""
import hashlib
import http.cookiejar
import io
import json
import os
from pathlib import Path
import pty
import re
import select
import sqlite3
from contextlib import closing
import ssl
import stat
import subprocess
import tarfile
import time
import urllib.request
import urllib.error

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0
assert Path("/proc/1/comm").read_text().strip() == "systemd"
upgrade_drill = os.getenv("CONNECT_HUB_RE_CI_GUIDED_UPGRADE") == "1"
schema_upgrade = os.getenv("CONNECT_HUB_RE_CI_SCHEMA_UPGRADE") == "1"
assert not schema_upgrade or upgrade_drill
if schema_upgrade:
    # Deterministic regression: only this disposable systemd guest has a
    # one-start budget over a long interval. Each explicitly validated package
    # transition needs a fresh budget, including the single rollback attempt.
    manager = Path("/etc/systemd/system.conf.d/90-re-ci-start-limit.conf")
    manager.parent.mkdir(parents=True, exist_ok=True)
    manager.write_text("[Manager]\nDefaultStartLimitIntervalSec=5min\nDefaultStartLimitBurst=1\n")
    subprocess.run(["systemctl", "daemon-reexec"], check=True)
package = ("/package/fixture-schema-two.deb" if schema_upgrade else
           "/package/fixture-before.deb" if upgrade_drill else "/package/connect-hub-re_amd64.deb")
bootstrap = os.getenv("CONNECT_HUB_RE_CI_BOOTSTRAP")
english = os.getenv("CONNECT_HUB_LANG") == "en"
def label(ru, en):
    return en if english else ru
def redact(value):
    return re.sub(r"(Пароль|Password): [^\s]+", r"\1: [redacted]", value)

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
host = os.getenv("CONNECT_HUB_RE_CI_HOST", "127.0.0.1")
complete_fixture = os.getenv("CONNECT_HUB_RE_CI_COMPLETE_INSTALL") == "1"
expected_version = os.getenv("CONNECT_HUB_RE_CI_EXPECTED_VERSION", "1.0.0")
if complete_fixture:
    assert bootstrap and host == "192.0.2.10" and expected_version in {"1.0.1","1.0.2","1.0.3","1.0.4","1.0.5","1.0.6","1.0.7", "1.0.8", "1.0.9", "1.1.0", "1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6"}
publication = os.getenv("CONNECT_HUB_RE_CI_PUBLICATION") == "1"
grpc_fixture = os.getenv("CONNECT_HUB_RE_CI_GRPC") == "1"
coexist_fixture = os.getenv("CONNECT_HUB_RE_CI_COEXIST") == "1"
assert not coexist_fixture or grpc_fixture
assert not grpc_fixture or (publication and not bootstrap and not schema_upgrade)
transcript = b""
status = None
try:
    prompts = [
        (label("Включить BBR", "Enable BBR"), b"y" if complete_fixture else b"n"), (label("Подкачка в ГиБ", "Swap in GiB"), b"0"),
        (label("Установить Fail2ban", "Install Fail2ban"), b"y" if complete_fixture else b"n"),
        (label("Публичный IPv4 или домен", "Public IPv4 or panel domain"), host.encode()), (label("Порт HTTPS панели", "Panel HTTPS port"), b"18443"),
    ]
    if publication or (bootstrap and os.getenv("CONNECT_HUB_RE_CI_DOMAIN") == "1"):
        prompts.append((label("Получать и продлевать", "Obtain and renew certificate"), b"n"))
    for prompt, reply in prompts:
        until = time.monotonic() + (240 if bootstrap and prompt == label("Включить BBR", "Enable BBR") else 30)
        while prompt.encode() not in transcript:
            if time.monotonic() > until:
                raise RuntimeError(f"prompt {prompt} not reached")
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    transcript += os.read(fd, 8192)
                except OSError as error:
                    text = redact(transcript.decode(errors="replace"))
                    raise RuntimeError(f"installer left before {prompt}: {text[-4000:]}") from error
        os.write(fd, reply + b"\n")
    until = time.monotonic() + (120 if complete_fixture else 65)
    while time.monotonic() < until:
        result = os.waitpid(pid, os.WNOHANG)
        if result[0]:
            status = os.waitstatus_to_exitcode(result[1])
            break
        if select.select([fd], [], [], 0.2)[0]:
            try:
                transcript += os.read(fd, 8192)
            except OSError as error:
                # Linux PTY masters signal EOF as EIO after the child closes the slave.
                if error.errno != 5:
                    raise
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
assert status == 0, redact(decoded)
username = re.search(r"(?:Логин|Login): (hub-re-[0-9a-f]+)", decoded)[1]
password = re.search(r"(?:Пароль|Password): ([0-9a-f]{48})", decoded)[1]
assert label("Адрес панели: ", "Panel address: ") + f"https://{host}:18443" in decoded
assert original.read_text() == "original installation"
context = ssl.create_default_context(cafile=os.getenv("CONNECT_HUB_RE_CI_CA", "/var/lib/connect-hub-re/tls/cert.pem"))
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
origin = f"https://{host}:18443"
request = urllib.request.Request(origin + "/api/v1/auth/login",
    data=json.dumps({"username": username, "password": password}).encode(),
    headers={"Origin": origin, "Content-Type": "application/json"})
with opener.open(request, timeout=5) as response:
    assert json.load(response)["username"] == username
    assert "Secure" in response.headers["Set-Cookie"]
assert json.load(opener.open(origin + "/api/v1/auth/session", timeout=5))["username"] == username
print("Guided Debian install: menus, generated credentials, verified HTTPS, real login and preserved older instance")

if bootstrap:
    # The bootstrap installs the published, fixed, previously verified release.
    # Confirm the real progress and retained archive against its hardcoded pins.
    for number in range(1, 6):
        assert label(f"[Подготовка {number}/5]", f"[Preparation {number}/5]") in decoded
        assert label(f"[Установка {number}/5]", f"[Installation {number}/5]") in decoded
    assert label("Компиляция не нужна.", "No compilation required.") in decoded
    assert not list(Path('/var/tmp').glob('connect-hub-re-build.*'))
    assert not any(line.startswith('re-build-') for line in Path('/etc/passwd').read_text().splitlines())
    recovery = Path("/var/lib/connect-hub-re-recovery")
    manifest = recovery / "current-package"
    updater = Path("/usr/lib/connect-hub-re/update.sh")
    assert updater.is_file() and not updater.is_symlink()
    assert stat.S_IMODE(updater.stat().st_mode) == 0o755 and updater.stat().st_uid == 0
    assert recovery.is_dir() and not recovery.is_symlink()
    assert stat.S_IMODE(recovery.stat().st_mode) == 0o700 and recovery.stat().st_uid == 0
    assert manifest.is_file() and not manifest.is_symlink()
    assert stat.S_IMODE(manifest.stat().st_mode) == 0o600 and manifest.stat().st_uid == 0
    directory, digest = manifest.read_text().split()
    assert re.fullmatch(r"install\.[A-Za-z0-9]{8}", directory)
    assert re.fullmatch(r"[a-f0-9]{64}", digest)
    folder = recovery / directory
    archive = folder / "next.deb"
    assert folder.is_dir() and not folder.is_symlink()
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700 and folder.stat().st_uid == 0
    assert archive.is_file() and not archive.is_symlink()
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600 and archive.stat().st_uid == 0
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
    version = subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "connect-hub-re"],text=True).strip()
    archived_version = subprocess.check_output(["dpkg-deb", "-f", archive, "Version"],text=True).strip()
    pinned = re.search(r"^source_rev=([a-f0-9]{40})$", Path(bootstrap).read_text(), re.MULTILINE)
    arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
    package_pin = re.search(rf"^package_sha(?:_{arch})?=([a-f0-9]{{64}})$", Path(bootstrap).read_text(), re.MULTILINE)
    assert pinned and package_pin and version == archived_version == expected_version
    assert digest == package_pin[1]
    assert Path("/usr/share/connect-hub-re/BUILD_SOURCE").read_text().strip() == pinned[1]
    recorded = subprocess.check_output(
        ["dpkg-deb", "--fsys-tarfile", str(archive)])
    with tarfile.open(fileobj=io.BytesIO(recorded), mode="r:") as package_tar:
        assert package_tar.extractfile("./usr/share/connect-hub-re/BUILD_SOURCE").read().decode().strip() == pinned[1]
    assert subprocess.run(["runuser", "-u", "connect-hub-re", "--", "test", "-r", str(archive)]).returncode != 0
    print(f"Guided Debian bootstrap: prebuilt {expected_version}, all ten visible stages, exact package retained in private root archive; no compilation")
    if expected_version in {"1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.1.0", "1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6"}:
        assert label("УСТАНОВКА ЗАВЕРШЕНА", "INSTALLATION COMPLETE") in decoded
        assert label("Вход администратора проверен.", "Administrator login verified.") in decoded
        for unit in ("connect-hub-re.service", "connect-hub-re-https.service"):
            subprocess.check_call(["systemctl", "is-enabled", "--quiet", unit])
            subprocess.check_call(["systemctl", "restart", unit])
        for attempt in range(20):
            try:
                assert json.load(opener.open(origin + "/api/v1/auth/session", timeout=5))["username"] == username
                break
            except (OSError, urllib.error.URLError):
                time.sleep(1)
        else:
            raise AssertionError("HTTPS session did not persist across service restart")
    if complete_fixture:
        assert "УСТАНОВКА ЗАВЕРШЕНА" in decoded and "Вход администратора проверен." in decoded
        assert decoded.count("Адрес панели: ") == decoded.count("Логин: ") == decoded.count("Пароль: ") == 1
        assert "ПАНЕЛЬ ПОКА НЕ ГОТОВА" not in decoded
        assert "Дополнительная настройка завершилась с ошибкой" not in decoded
        supported = subprocess.check_output(["sysctl","-n","net.ipv4.tcp_available_congestion_control"],text=True).split()
        if "bbr" in supported:
            assert subprocess.check_output(["sysctl","-n","net.ipv4.tcp_congestion_control"],text=True).strip() == "bbr"
        else:
            assert "BBR: не поддерживается ядром, пропускаю." in decoded
        assert not Path("/var/lib/connect-hub-re.swap").exists()
        subprocess.check_call(["systemctl","is-active","--quiet","fail2ban"])
        subprocess.check_call(["fail2ban-client","status","sshd"],stdout=subprocess.DEVNULL)
        assert Path("/etc/fail2ban/jail.d/91-connect-hub-re-sshd.local").is_file()
        subprocess.check_call(["systemctl","is-active","--quiet","connect-hub-re-guard.service"])
        for unit in ("connect-hub-re.service","connect-hub-re-https.service","connect-hub-re-security.timer","connect-hub-re-updates.service"):
            subprocess.check_call(["systemctl","is-enabled","--quiet",unit])
            subprocess.check_call(["systemctl","is-active","--quiet",unit])
        print("Complete installer: actual generated credentials shown once and verified, HTTPS no-SNI, selected BBR/Fail2ban, no swap, archive and all services ready")

# Inspect the actual local TLS leaf, not a file that might be stale. The
# self-signed demo is deliberately not trusted by the system CA store.
if not bootstrap and not schema_upgrade:
    private_endpoint=origin+"/api/v1/maintenance/https-certificate"
    anonymous=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
    try:
        anonymous.open(private_endpoint,timeout=12).close()
    except urllib.error.HTTPError as error:
        assert error.code == 401
    else:
        raise AssertionError("certificate status endpoint lacks authentication")
    observation=json.load(opener.open(private_endpoint,timeout=12))
    assert observation["host"]==host and observation["port"]==18443
    assert observation["state"]==("trusted" if os.getenv("CONNECT_HUB_RE_CI_PUBLICATION")=="1" else "untrusted"), observation["state"]
    assert observation["verify_code"]==(0 if os.getenv("CONNECT_HUB_RE_CI_PUBLICATION")=="1" else 18)
    expected_leaf=subprocess.check_output(["openssl","x509","-in","/var/lib/connect-hub-re/tls/cert.pem",
        "-noout","-sha256","-fingerprint","-dates","-dateopt","iso_8601"],text=True)
    fields=dict(line.split("=",1) for line in expected_leaf.splitlines())
    cert=observation["certificate"]
    assert cert["sha256_fingerprint"]==fields["sha256 Fingerprint"]
    assert cert["not_before"]==fields["notBefore"].replace(" ","T")
    assert cert["not_after"]==fields["notAfter"].replace(" ","T")
    assert cert["subject"] and cert["issuer"]
    print("Installed Debian HTTPS certificate: presented fingerprint, dates and system trust state verified")


protocol = os.getenv("CONNECT_HUB_RE_CI_PROTOCOL", "vless")
assert protocol in {"vless", "trojan", "vmess", "both", "all"}
protocols = {"both": ["vless", "trojan"], "all": ["vless", "trojan", "vmess"]}.get(protocol, [protocol])
network_path = f"/api/v1/network/{protocols[0]}"
state = json.load(opener.open(origin + network_path, timeout=5))
assert state["available"] == publication
if not bootstrap:
    for kind in ("vless", "trojan", "vmess"):
        advertised = json.load(opener.open(origin + f"/api/v1/network/{kind}", timeout=5))
        assert advertised["available"] == publication
    if not schema_upgrade:
        grpc_status = json.load(opener.open(origin + "/api/v1/network/vless-grpc",timeout=5))
        assert grpc_status["available"] == publication

def post(path, payload, timeout=8):
    req = urllib.request.Request(origin + path, data=json.dumps(payload).encode(),
        headers={"Origin": origin, "Content-Type": "application/json"})
    return json.load(opener.open(req, timeout=timeout))

if upgrade_drill:
    # Only the disposable fixture, before any connection runtime is active.
    assert not bootstrap
    base = Path("/var/lib/connect-hub-re")
    configuration = Path("/etc/connect-hub-re/environment")
    cert = base / "tls/cert.pem"
    frontend = Path("/etc/connect-hub-re/https.caddy")
    original_tls = hashlib.sha256(cert.read_bytes()).digest()
    original_frontend = frontend.read_bytes()
    marker = post("/api/v1/network/nodes", {
        "name": "HTTPS upgrade fixture", "host": "upgrade.fixture.invalid", "port": 443})
    old_package = Path(package)
    new_package = Path("/package/connect-hub-re_amd64.deb")
    bad_package = Path("/package/fixture-broken.deb")

    def checksum(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    pointer = Path("/var/lib/connect-hub-re-recovery/current-package")
    retained = pointer.read_bytes()
    assert retained.decode().split()[1] == checksum(old_package)

    def upgrade(target, previous, digest=None):
        args = ["bash", "/packaging/update.sh", "--package", str(target),
                "--sha256", digest or checksum(target)]
        if previous is not None:
            args += ["--rollback-package", str(previous), "--rollback-sha256", checksum(previous)]
        return subprocess.run(args, text=True, capture_output=True, timeout=110)

    def fresh_login():
        client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        req = urllib.request.Request(origin + "/api/v1/auth/login",
            data=json.dumps({"username": username, "password": password}).encode(),
            headers={"Origin": origin, "Content-Type": "application/json"})
        assert json.load(client.open(req, timeout=8))["username"] == username
        return client

    before = configuration.read_bytes()
    assert (b"CONNECT_HUB_SUBSCRIPTION_URLS=true" in before.splitlines()) == (publication and not schema_upgrade)
    assert (b"CONNECT_HUB_XRAY_PUBLISHED_GRPC=true" in before.splitlines()) == (publication and not schema_upgrade)
    if schema_upgrade:
        for unit in ("connect-hub-re.service", "connect-hub-re-https.service"):
            assert subprocess.check_output(["systemctl", "show", "-p", "StartLimitBurst", "--value", unit], text=True).strip() == "1"
        # Emulate an earlier installer that did not publish a cached package;
        # the exact old package remains available only through explicit input.
        pointer.rename(pointer.with_name("fixture-original-package"))
        refused = upgrade(new_package, None)
        assert refused.returncode != 0 and "нет сохранённого пакета отката" in refused.stderr
        assert configuration.read_bytes() == before
        configuration.write_bytes(before + b"CONNECT_HUB_SUBSCRIPTION_URLS=true\n")
        try:
            refused = upgrade(new_package, old_package)
            assert refused.returncode != 0 and "URL подписок требуют" in refused.stderr
        finally:
            configuration.write_bytes(before)
        configuration.write_bytes(before + b"CONNECT_HUB_XRAY_PUBLISHED_GRPC=true\n")
        try:
            refused = upgrade(new_package, old_package)
            assert refused.returncode != 0 and "gRPC требует соответствующего" in refused.stderr
        finally:
            configuration.write_bytes(before)
    # A custom frontend must be refused without changing service or data.
    frontend.write_bytes(original_frontend + b"\n# disposable custom configuration\n")
    try:
        custom = upgrade(new_package, old_package)
        assert custom.returncode != 0 and configuration.read_bytes() == before
    finally:
        frontend.write_bytes(original_frontend)
    assert json.load(opener.open(origin + "/api/v1/auth/session", timeout=5))["username"] == username
    rejected = upgrade(new_package, old_package, "0" * 64)
    assert rejected.returncode != 0 and configuration.read_bytes() == before
    assert json.load(opener.open(origin + "/api/v1/auth/session", timeout=5))["username"] == username
    if schema_upgrade:
        old_db = base / "connect-hub.sqlite"

        def verify_schema(path, versions):
            with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
                assert db.execute("SELECT version FROM _sqlx_migrations ORDER BY version").fetchall() == [(v,) for v in versions]
                assert db.execute("SELECT id FROM network_nodes WHERE id=?", (marker["id"],)).fetchone() == (marker["id"],)
                exists = db.execute("SELECT count(*) FROM sqlite_schema WHERE name='saved_subscriptions' AND type='table'").fetchone()[0]
                assert exists == int(3 in versions)
                access_exists = db.execute("SELECT count(*) FROM sqlite_schema WHERE name='subscription_access' AND type='table'").fetchone()[0]
                assert access_exists == int(4 in versions)
                tokens_exists = db.execute("SELECT count(*) FROM sqlite_schema WHERE name='integration_tokens' AND type='table'").fetchone()[0]
                assert tokens_exists == int(14 in versions)
                usage_exists = db.execute("SELECT count(*) FROM sqlite_schema WHERE name='xray_observed_usage' AND type='table'").fetchone()[0]
                assert usage_exists == int(5 in versions)
                heartbeat_exists = db.execute("SELECT count(*) FROM sqlite_schema WHERE name='node_heartbeat' AND type='table'").fetchone()[0]
                assert heartbeat_exists == int(6 in versions)
                policy_exists = db.execute("SELECT count(*) FROM sqlite_schema WHERE name='xray_network_policy' AND type='table'").fetchone()[0]
                assert policy_exists == int(7 in versions)
                control_exists = db.execute("SELECT count(*) FROM sqlite_schema WHERE name='node_control' AND type='table'").fetchone()[0]
                assert control_exists == int(8 in versions)
                for table in ("overview_host_history", "overview_xray_history"):
                    history_exists = db.execute("SELECT count(*) FROM sqlite_schema WHERE name=? AND type='table'", (table,)).fetchone()[0]
                    assert history_exists == int(10 in versions)
                if control_exists:
                    assert int(any(row[1]=="allow_inventory" for row in db.execute("PRAGMA table_info(node_control)")))==int(9 in versions)

        verify_schema(old_db, [1, 2])
        old_version = subprocess.check_output(["dpkg-deb", "-f", old_package, "Version"], text=True).strip()
        assert old_version.endswith("git340e280131b1")
        before_copies = set(base.glob("upgrade-*.sqlite"))
        schema_failure = upgrade(Path("/package/fixture-schema-broken.deb"), old_package)
        assert schema_failure.returncode == 1, (schema_failure.stdout, schema_failure.stderr)
        assert "Предыдущая версия снова отвечает" in schema_failure.stderr
        assert configuration.read_bytes() == before
        assert subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "connect-hub-re"], text=True) == old_version
        failed_copies = set(base.glob("upgrade-*.sqlite")) - before_copies
        assert len(failed_copies) == 1
        verify_schema(failed_copies.pop(), list(range(1,15)))
        verify_schema(old_db, [1, 2])
        opener = fresh_login()
        assert marker in json.load(opener.open(origin + "/api/v1/network/nodes", timeout=5))
        assert hashlib.sha256(cert.read_bytes()).digest() == original_tls
        assert frontend.read_bytes() == original_frontend
        print("Guided Debian schema upgrade: failed migrated copy kept separate, exact previous package and schema restored")

    success = upgrade(new_package, old_package if schema_upgrade else None)
    assert success.returncode == 0, (success.stdout, success.stderr)
    try:
        opener.open(origin + "/api/v1/auth/session", timeout=5).close()
    except urllib.error.HTTPError as error:
        assert error.code == 401
    else:
        raise AssertionError("an old session survived the upgrade")
    opener = fresh_login()
    assert marker in json.load(opener.open(origin + "/api/v1/network/nodes", timeout=5))
    assert base.joinpath("connect-hub.sqlite").is_file()
    upgraded = configuration.read_bytes()
    assert all(line in upgraded.splitlines() for line in before.splitlines() if not line.startswith(b"CONNECT_HUB_DATABASE="))
    assert any(line.startswith(b"CONNECT_HUB_DATABASE=/var/lib/connect-hub-re/upgrade-") for line in upgraded.splitlines())
    if schema_upgrade:
        active_copy = Path(next(line.decode().split("=", 1)[1] for line in upgraded.splitlines() if line.startswith(b"CONNECT_HUB_DATABASE=")))
        verify_schema(active_copy, list(range(1,15)))
        verify_schema(old_db, [1, 2])
        assert json.load(opener.open(origin + "/api/v1/subscriptions/saved", timeout=5)) == []
        print("Guided Debian schema upgrade: exact prior binary upgraded schema 2 to 14, old database and HTTPS identity retained")
    current_after = pointer.read_bytes()
    assert current_after != retained
    assert current_after.decode().split()[1] == checksum(new_package)
    failure = upgrade(bad_package, None)
    assert pointer.read_bytes() == current_after
    assert failure.returncode == 1, (failure.stdout, failure.stderr)
    assert "Предыдущая версия снова отвечает" in failure.stderr
    assert configuration.read_bytes() == upgraded
    opener = fresh_login()
    assert marker in json.load(opener.open(origin + "/api/v1/network/nodes", timeout=5))
    assert hashlib.sha256(cert.read_bytes()).digest() == original_tls
    assert frontend.read_bytes() == original_frontend
    assert json.load(opener.open(origin + network_path, timeout=5))["available"] == publication
    print("Guided Debian HTTPS upgrade and rollback: exact TLS identity and frontend unchanged; configuration and fresh login retained")
    if schema_upgrade:
        for unit in ("connect-hub-re.service", "connect-hub-re-https.service"):
            assert subprocess.check_output(["systemctl", "show", "-p", "StartLimitBurst", "--value", unit], text=True).strip() == "1"
        print("Guided Debian schema upgrade: repeated failure rollback respected unchanged one-start rate limit")
    if upgrade_drill:
        # The disposable upgrade fixtures have no running engines yet.
        # The packaged HTTPS unit Requires= the panel; stopping the panel
        # also stops that unit. Use the exact same Caddy executable, config
        # and service identity in a transient independent unit to exercise
        # an upstream error without weakening the packaged dependencies.
        hardened = b"request delete" in original_frontend
        assert hardened != schema_upgrade, "unexpected managed renderer generation"
        marker_secret, query_secret, referer_secret = (os.urandom(32).hex() for _ in range(3))
        marker_path = "/api/v1/health?fixture=" + query_secret
        headers = {"Authorization": "Bearer " + marker_secret,
                   "Referer": origin + "/fixture?marker=" + referer_secret}
        normal = urllib.request.Request(origin + marker_path, headers=headers)
        with opener.open(normal, timeout=5) as response:
            assert response.status == 200 and json.load(response)["storage"] == "ready"
        proxy_probe = "chre-ci-proxy-failure.service"
        proxy_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        subprocess.run(["systemctl", "stop", "connect-hub-re-https.service", "connect-hub-re.service"], check=True)
        try:
            subprocess.run(["systemd-run", "--unit=" + proxy_probe,
                "--property=Type=exec", "--property=User=connect-hub-re", "--property=Group=connect-hub-re",
                "--setenv=HOME=/var/lib/connect-hub-re",
                "/usr/lib/connect-hub-re/caddy", "run", "--config", str(frontend), "--adapter", "caddyfile"], check=True)
            for _ in range(20):
                try:
                    proxy_opener.open(origin + "/api/v1/health",timeout=3).close()
                except urllib.error.HTTPError as error:
                    assert error.code == 502
                    break
                except urllib.error.URLError:
                    time.sleep(0.5)
                else:
                    raise AssertionError("independent frontend unexpectedly reached a healthy upstream")
            else:
                raise AssertionError("independent frontend did not report upstream failure")
            request = urllib.request.Request(origin + marker_path, headers=headers)
            try:
                proxy_opener.open(request,timeout=5).close()
            except urllib.error.HTTPError as error:
                assert error.code == 502
            else:
                raise AssertionError("frontend did not report the expected upstream failure")
        finally:
            subprocess.run(["systemctl", "stop", proxy_probe], check=False)
            if schema_upgrade:
                # The subsequent independent journal test has its own explicit
                # stop/start, outside the package-maintenance regression.
                subprocess.run(["systemctl", "reset-failed", "connect-hub-re.service", "connect-hub-re-https.service"], check=True)
            subprocess.run(["systemctl", "start", "connect-hub-re.service", "connect-hub-re-https.service"], check=True)
        subprocess.run(["journalctl", "--sync"], check=True)
        log = subprocess.check_output(["journalctl", "-u", proxy_probe, "--no-pager"])
        assert b"connection refused" in log and b'"status":502' in log, "upstream error was not observed in the journal"
        assert marker_secret.encode() not in log, "synthetic Authorization marker appeared in frontend journal"
        if hardened:
            managed_log = subprocess.check_output(["journalctl", "-u", "connect-hub-re-https.service",
                "-u", "connect-hub-re.service", "--no-pager"])
            for secret in (marker_secret, query_secret, referer_secret):
                assert secret.encode() not in log + managed_log, "synthetic request secret appeared in managed journals"
        else:
            assert marker_path.encode() in log, "legacy error request was not observed"
        # Probe both restored managed units using unchanged certificate trust.
        for _ in range(20):
            try:
                opener.open(origin + "/api/v1/health",timeout=3).close()
                break
            except (urllib.error.HTTPError, urllib.error.URLError):
                time.sleep(0.5)
        else:
            raise AssertionError("restored service did not start")
        opener = fresh_login()
        assert marker in json.load(opener.open(origin + "/api/v1/network/nodes", timeout=5))
        assert hashlib.sha256(cert.read_bytes()).digest() == original_tls
        assert frontend.read_bytes() == original_frontend
        if hardened:
            print("Guided Debian hardened HTTPS: synthetic query, Authorization and Referer absent from normal and upstream-error journals")
        else:
            print("Guided Debian HTTPS upstream failure: synthetic Authorization marker absent from frontend journal")

if not bootstrap and not publication:
    try:
        opener.open(origin + "/api/v1/subscriptions/import?access=" + "a"*64,timeout=5).close()
    except urllib.error.HTTPError as error:
        assert error.code == 401
    else:
        raise AssertionError("subscription URL unexpectedly enabled on untrusted or legacy frontend")

if coexist_fixture:
    subprocess.run(["python3","/tests/package-hy2-coexist-setup.py"],check=True)
    for _ in range(60):
        try:
            if json.load(opener.open(origin+"/api/v1/health",timeout=3))["storage"]=="ready":break
        except (urllib.error.HTTPError,urllib.error.URLError):time.sleep(.25)
    else:raise RuntimeError("trusted panel did not restart with the worker")
    assert post("/api/v1/auth/login",{"username":username,"password":password})["username"]==username
    assert json.load(opener.open(origin+"/api/v1/runtime/hy2",timeout=5))["phase"]=="stopped"
    def hrecord(sni):
        return {"name":"Independent Hysteria2 fixture","protocol":"hysteria2","listen":"11.78.0.2",
            "port":24443,"enabled":True,"settings":{"sni":sni,"udp_enabled":True,"max_connections":32}}
    invalid=post("/api/v1/connections",hrecord("wrong.fixture.invalid"))
    try:
        post("/api/v1/network/vless-grpc",None)
        raise AssertionError("incorrect worker endpoint was excluded from Xray validation")
    except urllib.error.HTTPError as error: assert error.code==409
    with opener.open(urllib.request.Request(origin+"/api/v1/connections/"+invalid["id"],method="DELETE",
        headers={"Origin":origin}),timeout=8) as response: assert response.status==204
    hconn=post("/api/v1/connections",hrecord("hy2.fixture.invalid"))
    hcreds=post("/api/v1/runtime/hy2/credentials",None)
    hclient=post(f"/api/v1/connections/{hconn['id']}/clients",{"name":"Independent fixture client","enabled":True,"credentials":hcreds})
    hselection={"connection_id":hconn["id"],"client_id":hclient["id"]}
    profile=post(f"/api/v1/connections/{hconn['id']}/clients/{hclient['id']}/hy2-profile",
        {"server_host":"hy2.fixture.invalid","local_port":19801},timeout=25)
    fd=os.open("/var/tmp/re-ci-coexist-hy2-profile",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as stream:stream.write(profile["link"])
    assert json.load(opener.open(origin+"/api/v1/subscriptions/published/clients",timeout=5))["clients"]==[]
    print("Trusted Debian coexistence: exact worker ownership, mismatched SNI rejected, Hysteria2-only Xray choice list empty")

if publication:
    entries = {}
    for kind in protocols:
        endpoint = "/api/v1/network/vless-grpc" if kind=="vless" and grpc_fixture else f"/api/v1/network/{kind}"
        status = json.load(opener.open(origin + endpoint, timeout=5))
        assert status["entry"] is None
        entries[kind] = post(endpoint, None)
        try:
            post(endpoint, None)
        except urllib.error.HTTPError as error:
            assert error.code == 409
        else:
            raise AssertionError("a duplicate published connection was unexpectedly created")
    expiry_client = None
    if os.getenv("CONNECT_HUB_RE_CI_TEST_EXPIRY") == "1":
        assert not bootstrap and protocol == "all"
        expiry = int(time.time()) + 65
        connection_id = entries["vless"]["connection_id"]
        # Add a second VLESS key. The regular key and both other protocols
        # stay eligible, so this also exercises a mixed-lifetime engine.
        expiry_client = post(f"/api/v1/connections/{connection_id}/clients", {
            "name": "Disposable expiring VLESS client", "enabled": True,
            "expires_at": expiry,
            "credentials": {"id": "09c58742-ae8c-4950-8a72-9315224c6811"},
        })
        Path("/var/tmp/re-ci-expiry-deadline").write_text(str(expiry))
    if coexist_fixture:
        assets=json.load(opener.open(origin+"/api/v1/network/geodata",timeout=8))
        assert {a["name"]:a["sha256"] for a in assets}=={
            "geoip.dat":"283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4",
            "geosite.dat":"daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7"}
        assert all(a["verified"] and a["tags"] for a in assets)
        assert any(a["name"]=="geoip.dat" and "PRIVATE" in a["tags"] for a in assets)
        print("Installed Debian GeoData: exact managed release files and actual category identifiers verified")
        policy={"rules":[{"action":"reject","kind":"domain","value":"unused-policy.fixture.invalid"},
            {"action":"reject","kind":"geo-ip","value":"PRIVATE"}],"resolvers":[]}
        def put_policy(value):
            return json.load(opener.open(urllib.request.Request(origin+"/api/v1/network/xray-policy",
                data=json.dumps(value).encode(),method="PUT",headers={"Origin":origin,"Content-Type":"application/json"}),timeout=8))
        assert put_policy(policy)==policy
        assert json.load(opener.open(origin+"/api/v1/network/xray-policy",timeout=5))==policy
    status = post("/api/v1/runtime/xray", "start")
    assert status["phase"] == "running"
    assert status["active_connections"] == len(entries)
    if coexist_fixture:
        try:
            put_policy({"rules":[],"resolvers":[]})
        except urllib.error.HTTPError as error:
            assert error.code==409
        else:
            raise AssertionError("running Xray accepted a policy edit")
        assert json.load(opener.open(origin+"/api/v1/network/xray-policy",timeout=5))==policy
        print("Installed Debian Xray routing: saved policy used at startup, live edit refused")
        assert post("/api/v1/runtime/hy2","start",timeout=65)["phase"]=="running"
        assert json.load(opener.open(origin+"/api/v1/runtime/xray",timeout=5))["phase"]=="running"
        print("Trusted Debian coexistence: both independently supervised engines running")
    for kind, ids in entries.items():
        path = "/api/v1/connections/{connection_id}/clients/{client_id}/published-".format(**ids)
        profile = post(path + kind, None)
        if grpc_fixture and kind=="vless":
            assert "type=grpc" in profile["uri"] and "serviceName=connect-re-vless" in profile["uri"]
        output = Path(f"/var/tmp/re-ci-published-profile-{kind}")
        fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(profile["uri"])

    if os.getenv("CONNECT_HUB_RE_CI_TEST_CORE_UPDATE") == "1":
        assert not expiry_client and not coexist_fixture
        import zipfile
        app=Path("/usr/lib/connect-hub-re")
        state=Path("/var/lib/connect-hub-re-updates")
        binary=app/"xray"
        digest=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        initial=binary.read_bytes()
        files={f:digest(app/f) for f in ("geoip.dat","geosite.dat")}
        units=("connect-hub-re.service","connect-hub-re-https.service")
        def pids():
            return [subprocess.check_output(["systemctl","show","-p","MainPID","--value",unit]).strip() for unit in units]
        before=pids()
        env=Path("/etc/connect-hub-re/environment").read_bytes()
        def apply(candidate,ok):
            archive=state/"test-core.zip"
            with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr("xray",candidate)
                for f in files:z.write(app/f,f)
            result=subprocess.run([str(app/"update-core.sh"),"xray",str(archive),digest(archive),"v26.11.9",digest(binary)],timeout=150)
            assert (result.returncode==0)==ok
            archive.unlink()
            assert pids()==before
            observed=json.load(opener.open(origin+"/api/v1/runtime/xray",timeout=10))
            assert observed["phase"]=="running" and observed["active_connections"]==len(entries)
            assert Path("/etc/connect-hub-re/environment").read_bytes()==env
            assert files=={f:digest(app/f) for f in files}
            assert not Path("/etc/connect-hub-re/primary-maintenance").exists()
            for kind,ids in entries.items():
                path="/api/v1/connections/{connection_id}/clients/{client_id}/published-".format(**ids)
                assert post(path+kind,None)["uri"]==Path(f"/var/tmp/re-ci-published-profile-{kind}").read_text()
        # Real ELF replacement, followed by a candidate that validates but dies
        # on startup, exercising rollback from the already published binary.
        candidate=initial+b"\x00"
        apply(candidate,True)
        assert binary.read_bytes()==candidate
        apply(Path("/fixture/failing-xray").read_bytes(),False)
        assert binary.read_bytes()==candidate
        # Keep the new binary installed for the independent traffic acceptance.
        print("Published core update: active generation recovered, rollback verified, identical profiles, GeoData and HTTPS/panel PIDs")
    if not bootstrap:
        choices = json.load(opener.open(origin + "/api/v1/subscriptions/published/clients", timeout=5))
        assert choices["available"]
        selection = [entries[k] for k in reversed(protocols)]
        if coexist_fixture:
            assert len(choices["clients"])==len(selection)
            try:
                post("/api/v1/subscriptions/published/export",{"format":"links","entries":[hselection]})
                raise AssertionError("worker-owned credential exported as an Xray subscription")
            except urllib.error.HTTPError as error:assert error.code==404
        assert all(any(row["selection"] == entry for row in choices["clients"]) for entry in selection)
        export_url = "/api/v1/subscriptions/published/export"
        expected = "".join(Path(f"/var/tmp/re-ci-published-profile-{k}").read_text() + "\n" for k in reversed(protocols))
        for kind in protocols:
            assert Path(f"/var/tmp/re-ci-published-profile-{kind}").read_text() not in json.dumps(choices)
        result = post(export_url, {"format": "links", "entries": selection})
        assert result["data"] == expected
        import base64
        result = post(export_url, {"format": "base64", "entries": selection})
        assert base64.b64decode(result["data"]).decode() == expected
        result = post(export_url, {"format": "qr", "entries": selection[:1]})
        assert result["data"].startswith("<svg")
        print("Installed Debian private published export: exact ordered client links and Base64, single QR, metadata only in choice list")
        saved_url = "/api/v1/subscriptions/saved"
        saved = post(saved_url, {"name": "Disposable private group", "entries": selection})
        assert saved["entries"] == selection
        assert json.load(opener.open(origin + saved_url, timeout=5)) == [saved]
        assert post(f'{saved_url}/{saved["id"]}/export', {"format": "links"})["data"] == expected
        assert base64.b64decode(post(f'{saved_url}/{saved["id"]}/export', {"format": "base64"})["data"]).decode() == expected
        access_url = f'{saved_url}/{saved["id"]}/access'
        fetch_url = "/api/v1/subscriptions/fetch"
        import_url = "/api/v1/subscriptions/import"
        independent_fetch = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        def expect_denied(token=None):
            headers = {"Authorization": "Bearer " + token} if token else {}
            try:
                independent_fetch.open(urllib.request.Request(origin + fetch_url,headers=headers),timeout=5).close()
            except urllib.error.HTTPError as error:
                assert error.code == 401
            else:
                raise AssertionError("subscription fetch was not denied")
        def check_import(path, allowed=False, headers=None):
            try:
                with independent_fetch.open(urllib.request.Request(origin + path,
                        headers=headers or {}),timeout=5) as response:
                    assert allowed and response.status == 200
                    assert response.headers["Cache-Control"] == "no-store"
                    assert response.headers["Referrer-Policy"] == "no-referrer"
                    assert base64.b64decode(response.read()).decode() == expected
            except urllib.error.HTTPError as error:
                assert not allowed and error.code == 401
        expect_denied()
        check_import(import_url)
        first = post(access_url,{"lifetime_seconds":600})
        assert first["endpoint"] == origin + fetch_url and len(first["token"]) == 64
        first_path = import_url + "?access=" + first["token"]
        assert first["import_url"] == origin + first_path
        check_import(first_path, allowed=True)
        check_import(first_path + "&access=" + first["token"])
        check_import(first_path, headers={"Authorization":"Bearer "+first["token"]})
        check_import(fetch_url+"?access="+first["token"])
        check_import(import_url,headers={"Authorization":"Bearer "+first["token"]})
        metadata = json.load(opener.open(origin + access_url,timeout=5))
        assert metadata["expires_at"] == first["expires_at"] and first["token"] not in json.dumps(metadata)
        assert metadata["url_import_available"] is True
        def fetch(token):
            with independent_fetch.open(urllib.request.Request(origin + fetch_url,
                    headers={"Authorization":"Bearer "+token}),timeout=5) as response:
                assert response.headers["Cache-Control"] == "no-store"
                assert response.headers.get_content_type() == "text/plain"
                assert base64.b64decode(response.read()).decode() == expected
        fetch(first["token"])
        second = post(access_url,{"lifetime_seconds":600})
        expect_denied(first["token"])
        check_import(first_path)
        second_path=import_url+"?access="+second["token"]
        check_import(second_path,allowed=True)
        fetch(second["token"])
        with opener.open(urllib.request.Request(origin + access_url,headers={"Origin":origin},method="DELETE"),timeout=5) as response:
            assert response.status == 204
        expect_denied(second["token"])
        check_import(second_path)
        subprocess.run(["journalctl","--sync"],check=True)
        logs = subprocess.check_output(["journalctl","-u","connect-hub-re.service","-u","connect-hub-re-https.service","--no-pager"])
        assert all(grant["token"].encode() not in logs for grant in (first,second)), "synthetic capability appeared in service journal"
        print("Installed Debian subscription bearer: ordered export, rotation, revocation and no credential in journals verified")
        print("Installed Debian HTTPS subscription URL: ordered import, ambiguity rejection, rotation, revocation and no credential in journals verified")
        with opener.open(urllib.request.Request(origin + f'{saved_url}/{saved["id"]}',
                headers={"Origin": origin}, method="DELETE"), timeout=5) as response:
            assert response.status == 204
        assert json.load(opener.open(origin + saved_url, timeout=5)) == []
        print("Installed Debian saved subscriptions: authenticated ordered export and selection deletion verified")
    if expiry_client is not None:
        path = "/api/v1/connections/{connection_id}/clients/{id}/published-vless".format(**expiry_client)
        profile = post(path, None)
        fd = os.open("/var/tmp/re-ci-published-profile-expiring", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(profile["uri"])

# Older pinned launchers are deliberately checked against their own API.
# Check the fresh package against its generated password over trusted HTTPS.
if not bootstrap:
    for _ in range(3):
        metrics = json.load(opener.open(origin + "/api/v1/dashboard/host", timeout=5))
        if metrics["cpu_busy_percent"] is not None:
            break
    assert metrics["cpu_busy_percent"] is not None and 0 <= metrics["cpu_busy_percent"] <= 100
    for name in ("memory", "root_filesystem"):
        assert 0 <= metrics[name]["available_bytes"] <= metrics[name]["total_bytes"]
        assert metrics[name]["total_bytes"] > 0
    assert metrics["uptime_seconds"] > 0
    print("Installed Debian host metrics: authenticated CPU, memory, root filesystem and uptime")
    history_url = origin + "/api/v1/dashboard/host/history?minutes=2"
    deadline = time.monotonic() + 22
    while time.monotonic() < deadline:
        history = json.load(opener.open(history_url, timeout=5))
        if len(history) >= 2:
            break
        time.sleep(0.5)
    assert 2 <= len(history) <= 61, history
    assert history[-1]["sampled_at"] > history[-2]["sampled_at"] > 0
    assert history[-1]["memory"]["total_bytes"] > 0
    assert history[-1]["root_filesystem"]["total_bytes"] > 0
    print("Installed Debian host history: authenticated repeated in-process samples")
    versions = json.load(opener.open(origin + "/api/v1/maintenance/components", timeout=30))
    rows = {row["id"]: row for row in versions["items"]}
    for name in ("connect-hub-re", "caddy", "base-files"):
        installed = subprocess.check_output(
            ["/usr/bin/dpkg-query", "-W", "-f=${Version}", name]).decode()
        assert rows[name]["installed"] == installed, f"installed package version not observed: {name}"
    caddy_version = subprocess.check_output(
        ["/usr/lib/connect-hub-re/caddy", "version"]).decode().split()[0].removeprefix("v")
    assert rows["caddy-managed"]["installed"] == caddy_version
    assert rows["caddy-managed"]["state"] == "reported"
    assert rows["caddy-managed"]["candidate"] is None
    if os.getenv("CONNECT_HUB_RE_CI_NO_CADDY_PACKAGE") == "1":
        # Separate disposable fixture: the private HTTPS copy must survive
        # removing the system package. No package changes on a real host.
        subprocess.run(["/usr/bin/dpkg", "--remove", "caddy"], check=True)
        assert not Path("/usr/bin/caddy").exists()
        after = json.load(opener.open(origin + "/api/v1/maintenance/components", timeout=30))
        after_rows = {row["id"]: row for row in after["items"]}
        assert after_rows["caddy"]["installed"] is None
        assert after_rows["caddy-managed"]["installed"] == caddy_version
        print("Installed Debian managed Caddy: version observed without a system Caddy package")
    if publication:
        assert rows["xray"]["installed"] == "26.11.9"
        assert rows["xray"]["state"] == "verified"
    print("Installed Debian maintenance inventory: exact dpkg component versions and verified managed Xray where enabled")

    independent = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def login_with(client, secret):
        req = urllib.request.Request(origin + "/api/v1/auth/login",
            data=json.dumps({"username": username, "password": secret}).encode(),
            headers={"Origin": origin, "Content-Type": "application/json"})
        return client.open(req, timeout=8)

    with login_with(independent, password) as response:
        assert json.load(response)["username"] == username
    new_password = os.urandom(24).hex()
    rotate = urllib.request.Request(origin + "/api/v1/auth/password",
        data=json.dumps({"current_password": password, "new_password": new_password}).encode(),
        headers={"Origin": origin, "Content-Type": "application/json"})
    with opener.open(rotate, timeout=8) as response:
        assert response.status == 204
        cookie = response.headers["Set-Cookie"]
        assert "Max-Age=0" in cookie and "Secure" in cookie and "HttpOnly" in cookie
    for client in (opener, independent):
        try:
            client.open(origin + "/api/v1/auth/session", timeout=5).close()
        except urllib.error.HTTPError as error:
            assert error.code == 401
        else:
            raise AssertionError("an old session survived the password change")
    try:
        login_with(independent, password).close()
    except urllib.error.HTTPError as error:
        assert error.code == 401
    else:
        raise AssertionError("the installation password still worked after rotation")
    with login_with(opener, new_password) as response:
        assert json.load(response)["username"] == username
        fixture_cookie = response.headers["Set-Cookie"].split(";", 1)[0]
    if os.getenv("CONNECT_HUB_RE_CI_NODE")=="1":
        assert publication
        fd=os.open("/var/tmp/re-ci-node-session",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as stream:json.dump({"cookie":fixture_cookie},stream)
    if coexist_fixture:
        fd=os.open("/var/tmp/re-ci-coexist-session",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as stream:json.dump({"cookie":fixture_cookie,"xray":entries["vless"],"hy2":hselection,"username":username,"password":new_password},stream)
    if publication and expiry_client is not None:
        usage_url = origin + "/api/v1/runtime/xray/usage"
        try:
            urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)).open(usage_url, timeout=5).close()
        except urllib.error.HTTPError as error:
            assert error.code == 401
        else:
            raise AssertionError("traffic statistics unexpectedly accessible without a session")
        # A background sample may briefly own the private stats reader.
        until = time.monotonic() + 6
        while True:
            try:
                with opener.open(usage_url, timeout=8) as response:
                    initial_usage = json.load(response)
                    assert response.headers["Cache-Control"] == "no-store"
                break
            except urllib.error.HTTPError as error:
                assert error.code == 409 and time.monotonic() < until
                time.sleep(0.1)
        assert len(initial_usage["clients"]) == len(entries) + 1
        assert all(not row["uplink_bytes"] and not row["downlink_bytes"] for row in initial_usage["clients"])
        # Keep only a temporary test session inside the disposable server;
        # no token is printed, passed in arguments or exported to a client.
        temporary = {"cookie": fixture_cookie, "generation": initial_usage["generation"],
            "entries": list(entries.values()), "unobserved": expiry_client["id"]}
        fd = os.open("/var/tmp/re-ci-usage-session", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(temporary, stream)
    print("Installed Debian password rotation: both old HTTPS sessions revoked; only replacement password logged in")
