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
        "-o", "PermitRootLogin=prohibit-password", "-o", "PasswordAuthentication=yes",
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


def through_launcher(installer, action="1", lang="ru", identity="", user="root", ssh_password=None):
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
        prompts=[
            ("Язык / Language",lang,15),
            ("Действие" if lang=="ru" else "Action",action,15),
            ("IP-адрес или домен сервера" if lang=="ru" else "Server IP or hostname","127.0.0.1",15),
            ("Порт SSH" if lang=="ru" else "SSH port",str(SSH_PORT),15),
            ("Пользователь SSH" if lang=="ru" else "SSH user",user,15),
            ("Путь к приватному SSH-ключу" if lang=="ru" else "Private SSH key path",identity,15),
            ({"1":"Начать установку?","2":"Начать обновление?","3":"Удалить пакет RE?"}[action] if lang=="ru" else {"1":"Start installation?","2":"Start update?","3":"Remove RE package?"}[action],"y",15),
        ]
        if ssh_password is not None:
            prompts.append(("password:",ssh_password,30))
        if action=="1":
            assert lang=="ru"
            prompts += [("Включить BBR","n",600),("Подкачка в ГиБ","0",25),("Установить Fail2ban","n",25),
                        ("Публичный IPv4 или домен","127.0.0.1",25),("Порт HTTPS панели","18443",25)]
        for prompt,answer,seconds in prompts:
            expect(prompt,seconds)
            proc.write(answer+"\r")
        expect(closing, 180, allow_closing=True)
        transcript = VT.sub("", buf)
        username = re.search(r"Логин:\s*(hub-re-[0-9a-f]{8})", transcript)
        password = re.search(r"Пароль:\s*([0-9a-f]{48})", transcript)
        if action=="1" and (ORIGIN not in transcript or username is None or password is None):
            raise RuntimeError("The native launcher did not return the expected access details.")
        proc.write("\r")
        deadline = time.monotonic() + 10
        while proc.isalive() and time.monotonic() < deadline:
            time.sleep(0.1)
        if proc.isalive() or proc.exitstatus != 0:
            raise RuntimeError("The native launcher did not exit successfully.")
        return (username[1],password[1]) if action=="1" else None
    except RuntimeError:
        # This is only the disposable fixture transcript. Remove generated
        # passwords and terminal control codes before emitting diagnostics.
        snapshot = VT.sub("", buf)
        if ssh_password is not None:
            snapshot = snapshot.replace(ssh_password, "[redacted]")
        snapshot = re.sub(r"Пароль:[^\r\n]*", "Пароль: [redacted]", snapshot)
        snapshot = re.sub(r"[0-9a-fA-F]{36,}", "[redacted]", snapshot)
        snapshot = re.sub(r"[^\x20-\x7e\u0400-\u04ff\r\n]", "", snapshot)
        print("Fixture terminal tail:", ascii(snapshot[-1600:]), flush=True)
        raise
    finally:
        if proc.isalive():
            proc.terminate(force=True)


def prepare_release(distro,fixture):
    wsl(distro,"install","-d","-m","0700","/var/tmp/chre-win-fixture")
    for path in fixture.iterdir():
        if path.suffix not in (".deb",".pin",".sh",".py"):continue
        wsl(distro,"sh","-ec",'umask 077; cat > "$1"',"fixture","/var/tmp/chre-win-fixture/"+path.name,input=path.read_bytes(),timeout=180)
    wsl(distro,"systemd-run","--unit=chre-ci-release","/usr/bin/python3","/var/tmp/chre-win-fixture/release-fixture.py")
    for _ in range(30):
        try:
            wsl(distro,"test","-f","/var/tmp/chre-win-fixture/ready")
            return
        except RuntimeError:time.sleep(1)
    raise RuntimeError("The exact release TLS fixture never started.")

def verify_https(distro,credentials,pin):
    version,source,digest,_,_=pin.read_text().split()
    username,password=credentials
    pem=wsl(distro,"cat","/var/lib/connect-hub-re/tls/cert.pem").decode("ascii")
    trust=ssl.create_default_context(cadata=pem)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=trust),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def api(path,body=None):
        req=urllib.request.Request(ORIGIN+"/api/v1"+path,None if body is None else json.dumps(body).encode(),{"Content-Type":"application/json","Origin":ORIGIN})
        with opener.open(req,timeout=30) as res:return json.load(res)
    assert api("/health")["product"]=="Connect Hub Rust Edition"
    try:api("/network/nodes")
    except urllib.error.HTTPError as error:assert error.code==401
    else:raise RuntimeError("Private node API was accessible without authentication.")
    assert api("/auth/login",{"username":username,"password":password})["username"]==username
    assert api("/auth/session")["username"]==username
    assert api("/dashboard/host")["memory"]["total_bytes"]>0
    installed=wsl(distro,"dpkg-query","-W","-f=${Version}","connect-hub-re").decode().strip()
    assert installed==version
    assert wsl(distro,"cat","/usr/share/connect-hub-re/BUILD_SOURCE").decode().strip()==source
    recovery="/var/lib/connect-hub-re-recovery"
    directory,actual=wsl(distro,"cat",recovery+"/current-package").decode().split()
    assert actual==digest
    archive=f"{recovery}/{directory}/next.deb"
    assert wsl(distro,"sha256sum",archive).decode().split()[0]==digest
    assert wsl(distro,"stat","-c","%u:%a",archive).strip()==b"0:600"
    print(f"Native Windows installation verified: {version}, pinned build, login and private archive.",flush=True)
    return api

if __name__ == "__main__":
    if os.getenv("GITHUB_ACTIONS") != "true" or sys.platform != "win32" or len(sys.argv) != 6:
        raise SystemExit("This fixture must run on a disposable Windows Actions runner.")
    distro, installer, prior, fixture, mode = sys.argv[1:]
    fixture=Path(fixture).resolve(strict=True)
    installer=Path(installer).resolve(strict=True)
    prior=Path(prior).resolve(strict=True)
    current_pin=fixture/"current.pin"
    previous_pin=fixture/"previous.pin"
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
        prepare_release(distro,fixture)
        prepare_ssh(distro, ssh_dir)
        if lifetime.poll() is not None:
            raise RuntimeError("The Debian WSL2 guest lifetime client exited.")
        print("Native OpenSSH verified the isolated Debian host key.", flush=True)
        if mode=="fresh":
            verify_https(distro,through_launcher(installer),current_pin)
        elif mode=="upgrade":
            credentials=through_launcher(prior)
            api=verify_https(distro,credentials,previous_pin)
            marker=api("/network/nodes",{"name":"Windows upgrade fixture","host":"node.fixture.invalid","port":443})
            certificate=wsl(distro,"cat","/var/lib/connect-hub-re/tls/cert.pem")
            # Exercise password login, non-root sudo and the explicit key path.
            password=(fixture/"fixture-password.txt").read_text().strip()
            assert re.fullmatch(r"[a-f0-9]{48}",password)
            assert wsl(distro,"id","-un","ci-ops").strip()==b"ci-ops"
            wsl(distro,"sudo","-u","ci-ops","sudo","-n","true")
            through_launcher(installer,"2","en",user="ci-ops",ssh_password=password)
            api=verify_https(distro,credentials,current_pin)
            assert marker in api("/network/nodes")
            assert wsl(distro,"cat","/var/lib/connect-hub-re/tls/cert.pem")==certificate
            # Repeated update is an honest no-op.
            through_launcher(installer,"2","en",str(ssh_dir/"id_ed25519"))
            config=wsl(distro,"cat","/etc/connect-hub-re/environment")
            through_launcher(installer,"3","en")
            assert b"installed" not in wsl(distro,"sh","-c","dpkg-query -W -f='${db:Status-Status}' connect-hub-re 2>/dev/null || true")
            assert wsl(distro,"cat","/etc/connect-hub-re/environment")==config
            wsl(distro,"test","-d","/var/lib/connect-hub-re")
            wsl(distro,"test","-f","/var/lib/connect-hub-re-recovery/current-package")
            assert wsl(distro,"systemctl","show","-p","ActiveState","--value","connect-hub-re.service").strip()!=b"active"
            print("Native Windows upgrade kept the node and TLS identity; repeated update and data-preserving removal verified.",flush=True)
        else:raise RuntimeError("Invalid fixture mode.")
    finally:
        if lifetime.poll() is None:
            lifetime.terminate()
            lifetime.wait(timeout=10)
        for f in fixture_files:
            f.unlink(missing_ok=True)
