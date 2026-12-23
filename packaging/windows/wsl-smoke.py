"""Install from the native Windows launcher into an ephemeral Debian WSL2 guest."""
import http.cookiejar
import json
import os
from pathlib import Path
import queue
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from winpty import PtyProcess
from winpty.enums import Backend

SSH_PORT = 2222
ORIGIN = "https://127.0.0.1:18443"
VT = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def wsl(distro, *cmd, input=None, timeout=30):
    proc = subprocess.run(
        ["wsl.exe", "--distribution", distro, "--user", "root", "--exec", *cmd],
        input=input, capture_output=True, timeout=timeout,
    )
    if proc.returncode:
        # Never echo the native command output, which can include fixture data.
        raise RuntimeError(f"Debian guest command {cmd[0]} failed: {proc.returncode}")
    return proc.stdout


def prepare_ssh(distro, ssh_dir):
    ssh_dir.mkdir(exist_ok=True)
    identity = ssh_dir / "id_ed25519"
    known_hosts = ssh_dir / "known_hosts"
    if any(p.exists() for p in (identity, identity.with_suffix(".pub"), known_hosts)):
        raise RuntimeError("The disposable Windows runner already has SSH state.")
    keygen = Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh-keygen.exe"
    subprocess.run(
        [str(keygen), "-q", "-t", "ed25519", "-N", "", "-f", str(identity)],
        check=True, timeout=20,
    )
    if wsl(distro, "cat", "/proc/1/comm").strip() != b"systemd":
        raise RuntimeError("WSL2 Debian did not boot with systemd as PID 1.")
    wsl(distro, "install", "-d", "-m", "0700", "/root/.ssh")
    wsl(
        distro, "sh", "-ec", "umask 077; cat > /root/.ssh/authorized_keys",
        input=identity.with_suffix(".pub").read_bytes(),
    )
    wsl(distro, "install", "-d", "-m", "0755", "/run/sshd")
    wsl(distro, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/run/sshd/chre-host")
    host_pub = wsl(distro, "cat", "/run/sshd/chre-host.pub").split()
    if len(host_pub) < 2 or host_pub[0] != b"ssh-ed25519":
        raise RuntimeError("Could not read the known guest host key from WSL.")
    known_hosts.write_bytes(b"[127.0.0.1]:2222 " + b" ".join(host_pub[:2]) + b"\n")
    wsl(
        distro, "systemd-run", "--unit=chre-ci-ssh", "/usr/sbin/sshd", "-D",
        "-e", "-f", "/dev/null", "-p", str(SSH_PORT), "-h", "/run/sshd/chre-host",
        "-o", "ListenAddress=127.0.0.1", "-o", "UsePAM=yes",
        "-o", "PermitRootLogin=prohibit-password", "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no", "-o", "AllowTcpForwarding=no",
    )
    # Prove reachability and acceptance of the separately acquired host key.
    ssh = keygen.with_name("ssh.exe")
    for _ in range(15):
        try:
            result = subprocess.run(
                [str(ssh), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                 "-o", "ConnectTimeout=2", "-p", str(SSH_PORT), "root@127.0.0.1", "true"],
                capture_output=True, timeout=4,
            )
            if result.returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(1)
    raise RuntimeError("Native OpenSSH could not verify and reach the WSL2 guest.")


def through_launcher(installer):
    chunks = queue.Queue()
    proc = PtyProcess.spawn([str(installer)], dimensions=(64, 250), backend=Backend.ConPTY)

    def reader():
        try:
            while proc.isalive():
                text = proc.read(8192)
                if text:
                    chunks.put(text)
        except (EOFError, OSError):
            pass
        finally:
            chunks.put(None)

    threading.Thread(target=reader, daemon=True).start()
    buf = ""

    closing = "Нажми Enter, чтобы закрыть окно."

    def expect(prompt, seconds, *, allow_closing=False):
        nonlocal buf
        deadline = time.monotonic() + seconds
        while prompt not in VT.sub("", buf):
            if not allow_closing and closing in VT.sub("", buf):
                raise RuntimeError(f"The launcher ended before {prompt!r}.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f"Timed out while waiting for {prompt!r}.")
            try:
                chunk = chunks.get(timeout=remaining)
            except queue.Empty:
                raise RuntimeError(f"Timed out while waiting for {prompt!r}.") from None
            if chunk is None:
                raise RuntimeError(f"The launcher closed before {prompt!r}.")
            buf += chunk
            if len(buf) > 1024 * 1024:
                raise RuntimeError("Unexpectedly large interactive transcript.")

    try:
        for prompt, answer, seconds in [
            ("IP-адрес или домен сервера", "127.0.0.1", 15),
            ("Порт SSH", str(SSH_PORT), 15),
            ("Пользователь SSH", "root", 15),
            ("Начать установку?", "y", 15),
            ("Включить BBR", "n", 600),
            ("Подкачка в ГиБ", "0", 25),
            ("Установить Fail2ban", "n", 25),
            ("Публичный IPv4 или домен", "127.0.0.1", 25),
            ("Порт HTTPS панели", "18443", 25),
        ]:
            expect(prompt, seconds)
            proc.write(answer + "\r")
        expect(closing, 180, allow_closing=True)
        transcript = VT.sub("", buf)
        username = re.search(r"Логин:\s*(hub-re-[0-9a-f]{8})", transcript)
        password = re.search(r"Пароль:\s*([0-9a-f]{48})", transcript)
        if ORIGIN not in transcript or username is None or password is None:
            raise RuntimeError("The native launcher did not return the expected access details.")
        proc.write("\r")
        deadline = time.monotonic() + 10
        while proc.isalive() and time.monotonic() < deadline:
            time.sleep(0.1)
        if proc.isalive() or proc.exitstatus != 0:
            raise RuntimeError("The native launcher did not exit successfully.")
        return username[1], password[1]
    except RuntimeError:
        # This is only the disposable fixture transcript. Remove generated
        # passwords and terminal control codes before emitting diagnostics.
        snapshot = VT.sub("", buf)
        snapshot = re.sub(r"Пароль:[^\r\n]*", "Пароль: [redacted]", snapshot)
        snapshot = re.sub(r"[0-9a-fA-F]{36,}", "[redacted]", snapshot)
        snapshot = re.sub(r"[^\x20-\x7e\u0400-\u04ff\r\n]", "", snapshot)
        print("Fixture terminal tail:", ascii(snapshot[-1600:]), flush=True)
        raise
    finally:
        if proc.isalive():
            proc.terminate(force=True)


def verify_https(distro, username, password):
    pem = wsl(distro, "cat", "/var/lib/connect-hub-re/tls/cert.pem").decode("ascii")
    trust = ssl.create_default_context(cadata=pem)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=trust),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )
    with opener.open(ORIGIN + "/api/v1/health", timeout=10) as res:
        if json.load(res)["product"] != "Connect Hub Rust Edition":
            raise RuntimeError("Did not reach the installed panel.")
    metrics_url = ORIGIN + "/api/v1/dashboard/host"
    usage_url = ORIGIN + "/api/v1/runtime/xray/usage"
    export_url = ORIGIN + "/api/v1/subscriptions/published/clients"
    saved_url = ORIGIN + "/api/v1/subscriptions/saved"
    observed_url = ORIGIN + "/api/v1/runtime/xray/observed-usage"
    certificate_url = ORIGIN + "/api/v1/maintenance/https-certificate"
    for private_url in (metrics_url, usage_url, export_url, saved_url, observed_url, certificate_url):
        try:
            with opener.open(private_url, timeout=10):
                raise RuntimeError("An installed private endpoint is not protected by login.")
        except urllib.error.HTTPError as error:
            if error.code != 401:
                raise

    login = urllib.request.Request(
        ORIGIN + "/api/v1/auth/login",
        json.dumps({"username": username, "password": password}).encode(),
        {"Content-Type": "application/json", "Origin": ORIGIN},
    )
    with opener.open(login, timeout=10) as res:
        if json.load(res)["username"] != username or "Secure" not in res.headers.get("Set-Cookie", ""):
            raise RuntimeError("The panel did not authenticate with a secure session.")
    with opener.open(ORIGIN + "/api/v1/auth/session", timeout=10) as res:
        if json.load(res)["username"] != username:
            raise RuntimeError("The authenticated panel session did not persist.")
    for _ in range(3):
        with opener.open(metrics_url, timeout=10) as res:
            metrics = json.load(res)
        cpu = metrics["cpu_busy_percent"]
        if cpu is not None:
            break
    if cpu is None or not 0 <= cpu <= 100 or metrics["uptime_seconds"] <= 0:
        raise RuntimeError("The installed package did not report valid CPU and uptime.")
    for name in ("memory", "root_filesystem"):
        data = metrics[name]
        if data["total_bytes"] <= 0 or not 0 <= data["available_bytes"] <= data["total_bytes"]:
            raise RuntimeError(f"The installed package did not report valid {name}.")

    history_url = ORIGIN + "/api/v1/dashboard/host/history"
    deadline = time.monotonic() + 22
    while time.monotonic() < deadline:
        with opener.open(history_url, timeout=10) as res:
            history = json.load(res)
        if len(history) >= 2:
            break
        time.sleep(0.5)
    if not 2 <= len(history) <= 241 or history[-1]["sampled_at"] <= history[-2]["sampled_at"]:
        raise RuntimeError("The installed host did not report repeated real measurements.")
    with opener.open(ORIGIN + "/api/v1/maintenance/components", timeout=30) as res:
        inventory = json.load(res)
    rows = {row["id"]: row for row in inventory["items"]}
    installed = wsl(distro, "/usr/bin/dpkg-query", "-W", "-f=${Version}", "connect-hub-re").decode().strip()
    if rows["connect-hub-re"]["installed"] != installed:
        raise RuntimeError("The installed package version was not observed by the maintenance API.")
    expected_source = "446a8860dc7eb7e24c67636a0c333611a8e292e7"
    if installed != "1.0.0" or inventory["panel_version"] != installed:
        raise RuntimeError("The native launcher installed an unexpected package or panel version.")
    if wsl(distro, "cat", "/usr/share/connect-hub-re/BUILD_SOURCE").decode().strip() != expected_source:
        raise RuntimeError("The native launcher installed an unexpected package source.")
    print("Windows-installed Debian: repeated host history, exact 1.0.0 and pinned source verified.")

    recovery = "/var/lib/connect-hub-re-recovery"
    pointer = recovery + "/current-package"
    directory, digest = wsl(distro, "cat", pointer).decode().split()
    if not re.fullmatch(r"install\.[A-Za-z0-9]{8}", directory) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise RuntimeError("The installed package archive pointer is invalid.")
    folder = recovery + "/" + directory
    archive = folder + "/next.deb"
    for path, mode in ((recovery, b"0:700"), (folder, b"0:700"),
                       (pointer, b"0:600"), (archive, b"0:600")):
        wsl(distro, "test", "!", "-L", path)
        if wsl(distro, "stat", "-c", "%u:%a", path).strip() != mode:
            raise RuntimeError("Installed package archive permissions are invalid.")
    if wsl(distro, "sha256sum", archive).decode().split()[0] != digest:
        raise RuntimeError("The retained package does not match the recorded digest.")
    if wsl(distro, "dpkg-deb", "-f", archive, "Version").decode().strip() != installed:
        raise RuntimeError("The retained package is not the installed version.")
    archive_source = wsl(distro, "sh", "-ec",
        'dpkg-deb --fsys-tarfile "$1" | tar -xOf - ./usr/share/connect-hub-re/BUILD_SOURCE',
        "fixture", archive).decode().strip()
    if archive_source != expected_source:
        raise RuntimeError("The exact archive does not retain the pinned source.")
    wsl(distro, "sh", "-ec", 'if runuser -u connect-hub-re -- test -r "$1"; then exit 1; fi', "fixture", archive)
    updater = "/usr/lib/connect-hub-re/update.sh"
    wsl(distro, "test", "!", "-L", updater)
    if wsl(distro, "stat", "-c", "%u:%a", updater).strip() != b"0:755":
        raise RuntimeError("The installed updater is not root controlled.")
    print("Windows-installed Debian: exact archived package and isolated root-only updater verified.")

    maintenance_help = wsl(distro, "/usr/lib/connect-hub-re/connect-hub", "os-maintenance", "--help").decode()
    for command in ("refresh", "security-direct", "upgrade-direct", "upgrade-with-dependencies"):
        if command not in maintenance_help:
            raise RuntimeError("The installed operator maintenance CLI is incomplete.")
    print("Windows-installed Debian: operator APT maintenance commands available (no system updates executed).")


    caddy_version = wsl(distro, "/usr/lib/connect-hub-re/caddy", "version").decode().split()[0].removeprefix("v")
    managed = rows["caddy-managed"]
    if managed["installed"] != caddy_version or managed["state"] != "reported" or managed["candidate"] is not None:
        raise RuntimeError("The maintenance API did not observe the managed HTTPS frontend.")
    package_rows = wsl(distro, "/usr/bin/dpkg-query", "-W", "-f=${binary:Package}\t${db:Status-Abbrev}\t${Version}\n").decode()
    caddy_packages = [
        version for name, status, version in (line.split("\t") for line in package_rows.splitlines())
        if name.split(":")[0] == "caddy" and status == "ii "
    ]
    system_version = caddy_packages[0] if caddy_packages else None
    if len(caddy_packages) > 1 or rows["caddy"]["installed"] != system_version:
        raise RuntimeError("The system Caddy package and managed HTTPS frontend were not distinguished.")
    with opener.open(usage_url, timeout=10) as res:
        if json.load(res) is not None:
            raise RuntimeError("A fresh installation incorrectly reports active Xray usage.")
    with opener.open(observed_url, timeout=10) as res:
        if json.load(res) != []:
            raise RuntimeError("A fresh installation contains unexpected saved usage.")
    with opener.open(certificate_url, timeout=15) as res:
        observed = json.load(res)
    if (observed["state"] != "untrusted" or observed["verify_code"] != 18
            or observed["host"] != "127.0.0.1" or observed["port"] != 18443):
        raise RuntimeError("The demo certificate was not honestly reported as untrusted.")
    cert = observed["certificate"]
    actual_leaf = wsl(distro, "openssl", "x509", "-in", "/var/lib/connect-hub-re/tls/cert.pem",
                      "-noout", "-sha256", "-fingerprint").decode().strip().split("=", 1)[1]
    if cert["sha256_fingerprint"] != actual_leaf:
        raise RuntimeError("The HTTPS certificate probe did not observe the installed leaf.")
    print("Windows-installed Debian: private saved usage and actual demo certificate status verified.")
    with opener.open(export_url, timeout=10) as res:
        if json.load(res) != {"available": False, "clients": []}:
            raise RuntimeError("The self-signed installation incorrectly enables published exports.")
    print("Windows-installed Debian: managed Caddy, private usage and export boundaries verified.")
    with opener.open(saved_url, timeout=10) as res:
        if json.load(res) != []:
            raise RuntimeError("The fresh installation contains unexpected saved subscriptions.")
    try:
        with opener.open(ORIGIN + "/api/v1/subscriptions/import?access=" + "a"*64, timeout=10):
            raise RuntimeError("The self-signed installation incorrectly enables subscription URL import.")
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
    environment = wsl(distro, "cat", "/etc/connect-hub-re/environment")
    if b"CONNECT_HUB_SUBSCRIPTION_URLS=" in environment:
        raise RuntimeError("The self-signed installation enabled subscription URLs.")
    print("Windows-installed Debian: private saved selections and disabled demo subscription URLs verified.")

    timer = "connect-hub-re-backup.timer"
    if wsl(distro, "systemctl", "show", "-p", "UnitFileState", "--value", timer).strip() != b"disabled":
        raise RuntimeError("The installed backup timer is missing or enabled by default.")
    if wsl(distro, "systemctl", "show", "-p", "ActiveState", "--value", timer).strip() != b"inactive":
        raise RuntimeError("The installed backup timer started without authorization.")
    recovery_help = wsl(distro, "/usr/lib/connect-hub-re/connect-hub", "recover-admin", "--help")
    if b"recover-admin" not in recovery_help or b"--username" not in recovery_help:
        raise RuntimeError("The installed package does not contain local administrator recovery.")
    print("Windows-installed Debian: authenticated host metrics, opt-in backup and recovery command verified.")


if __name__ == "__main__":
    if os.getenv("GITHUB_ACTIONS") != "true" or sys.platform != "win32" or len(sys.argv) != 3:
        raise SystemExit("This fixture must run on a disposable Windows Actions runner.")
    distro, installer = sys.argv[1:]
    if not re.fullmatch(r"ConnectHubDebianCI-[0-9]+-[0-9]+", distro):
        raise SystemExit("Only a dedicated CI guest is allowed.")
    ssh_dir = Path(os.environ["USERPROFILE"]) / ".ssh"
    fixture_files = [ssh_dir / n for n in ("id_ed25519", "id_ed25519.pub", "known_hosts")]
    if any(p.exists() for p in fixture_files):
        raise SystemExit("The disposable Windows runner already has SSH state.")
    # A WSL2 systemd service does not keep its guest alive. Hold one foreground
    # WSL client until the external Windows SSH and HTTPS checks are complete.
    lifetime = subprocess.Popen(
        ["wsl.exe", "--distribution", distro, "--user", "root", "--exec", "sleep", "1800"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        prepare_ssh(distro, ssh_dir)
        if lifetime.poll() is not None:
            raise RuntimeError("The Debian WSL2 guest lifetime client exited.")
        print("Native OpenSSH verified the isolated Debian host key.", flush=True)
        verify_https(distro, *through_launcher(Path(installer).resolve(strict=True)))
        print("Native Windows launcher installed Connect Hub RE; HTTPS and login verified.")
    finally:
        if lifetime.poll() is None:
            lifetime.terminate()
            lifetime.wait(timeout=10)
        for f in fixture_files:
            f.unlink(missing_ok=True)
