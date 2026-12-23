"""Exercise the actual security observer and SSH jail on a disposable Debian 13 host."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import pty
import select
import stat
import subprocess
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0 and Path("/proc/1/comm").read_text().strip() == "systemd"
binary = "/usr/lib/connect-hub-re/connect-hub"
pkg = "/package/connect-hub-re_amd64.deb"
jail = Path("/etc/fail2ban/jail.d/91-connect-hub-re-sshd.local")
service = "connect-hub-re-security.service"
timer = "connect-hub-re-security.timer"
test_ip = "192.0.2.77"


def run(*args):
    return subprocess.check_output(args, text=True)


def interactive(args, prompts, success=True):
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(args[0], args)
    output = b""
    try:
        for prompt, answer in prompts:
            deadline = time.monotonic() + 45
            while prompt not in output:
                assert time.monotonic() < deadline, output[-1500:]
                if select.select([fd], [], [], 0.2)[0]:
                    output += os.read(fd, 8192)
            os.write(fd, answer + b"\n")
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            done, code = os.waitpid(pid, os.WNOHANG)
            if done:
                assert (os.waitstatus_to_exitcode(code) == 0) == success, output[-3500:]
                return
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    output += os.read(fd, 8192)
                except OSError:
                    time.sleep(0.1)
        raise AssertionError(output[-3500:])
    finally:
        os.close(fd)


# Start a real SSH listener in the network-isolated test host. The fixture
# intentionally makes exactly one unsuccessful login using a test account.
subprocess.check_call(["systemctl", "stop", "fail2ban.service"])
subprocess.check_call(["systemctl", "start", "ssh.service"])
subprocess.check_call(["useradd", "--create-home", "re-security-fixture"])
subprocess.run(["chpasswd"], input=b"re-security-fixture:disposable-correct-password\n", check=True)
password = b"disposable-ci-test-password"
interactive(["bash", "/packaging/install.sh", "--package", pkg, "--sha256",
             hashlib.sha256(Path(pkg).read_bytes()).hexdigest(), "--admin", "fixture", "--fail2ban"],
            [(b"Choose administrator password", password), (b"Confirm password", password)])
subprocess.check_call(["systemd-analyze","verify",service,timer,"connect-hub-re-guard.service"])
assert jail.exists() and "maxretry = 5" in jail.read_text()
assert "sshd" in run("fail2ban-client", "status")
subprocess.check_call(["systemctl", "is-enabled", "--quiet", timer])

origin = "http://127.0.0.1:18080"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
login = urllib.request.Request(origin+"/api/v1/auth/login",
    data=json.dumps({"username":"fixture","password":password.decode()}).encode(),
    headers={"Origin":origin,"Content-Type":"application/json"})
assert json.load(opener.open(login, timeout=5))["username"] == "fixture"
try:
    urllib.request.urlopen(origin+"/api/v1/security/status", timeout=5)
    raise AssertionError("unauthenticated security observation accepted")
except urllib.error.HTTPError as error:
    assert error.code == 401, error.code


def observe():
    # The production timer runs once per minute. This deliberately accelerated
    # fixture must respect systemd\u2019s default five starts per ten seconds,
    # including the timer\u2019s first activation; do not reset or relax its budget.
    time.sleep(3)
    subprocess.check_call(["systemctl", "start", service])
    result = json.load(opener.open(origin+"/api/v1/security/status", timeout=5))
    assert result["state"] == "measured", result
    assert result["ssh"] is not None, result
    return result


before = observe()
assert before["guard"]["state"] == "active", before
logs=json.load(opener.open(origin+"/api/v1/dashboard/logs",timeout=5))
assert logs is not None and logs["checked_at"]>0 and logs["lines"], logs
assert any("запущена" in l["message"] or "вошёл" in l["message"] or "listening" in l["message"] for l in logs["lines"]), logs
assert all(l.get("source") in ("Connect Hub RE", "systemd", "") for l in logs["lines"]), logs
log_snapshot=Path("/run/connect-hub-re-security/dashboard-logs.json")
assert log_snapshot.stat().st_uid==0 and stat.S_IMODE(log_snapshot.stat().st_mode)==0o640
assert before["guard"]["max_retry"] == 5, before
assert before["guard"]["find_time"] == 600, before
assert before["guard"]["ban_time"] == 600, before
snapshot = Path("/run/connect-hub-re-security/status.json")
assert snapshot.stat().st_uid == 0 and stat.S_IMODE(snapshot.stat().st_mode) == 0o640
assert snapshot.parent.stat().st_uid == 0 and stat.S_IMODE(snapshot.parent.stat().st_mode) == 0o750
assert subprocess.run(["runuser","-u","re-security-fixture","--","cat",str(snapshot)], capture_output=True).returncode != 0
assert subprocess.run(["runuser","-u","connect-hub-re","--",binary,"security-collect"], capture_output=True).returncode != 0
assert subprocess.run([binary,"ssh-guard","ban",test_ip], input=b"APPLY\n",capture_output=True).returncode != 0

pubkey = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
known_hosts = Path("/tmp/re-security-known-hosts")
known_hosts.write_text("127.0.0.1 "+pubkey[0]+" "+pubkey[1]+"\n")
interactive(["ssh","-o","StrictHostKeyChecking=yes","-o",f"UserKnownHostsFile={known_hosts}",
             "-o","HostKeyAlgorithms=ssh-ed25519","-o","PreferredAuthentications=password",
             "-o","NumberOfPasswordPrompts=1","re-security-fixture@127.0.0.1","true"],
            [(b"password:",b"disposable-incorrect-password")],success=False)
subprocess.check_call(["journalctl","--sync"])
for _ in range(10):
    time.sleep(1)
    after = observe()
    if after["ssh"]["day"]["failures"] > before["ssh"]["day"]["failures"]:
        break
else:
    raise AssertionError(("real OpenSSH failure missing", after))
assert any(row["address"]=="127.0.0.1" for row in after["ssh"]["sources"])
assert len(after["ssh"]["day_chart"]) == 24
assert sum(after["ssh"]["day_chart"]) == after["ssh"]["day"]["failures"]
assert after["ssh"]["last_failure"] > 0
assert "re-security-fixture" not in json.dumps(after) and "disposable-incorrect-password" not in json.dumps(after)
print("Installed Debian security: actual failed OpenSSH authentication counted, no raw message or username; private authenticated snapshot")

# Exercise typed terminal maintenance and real Fail2ban state.
def guard(*args, answer=b"APPLY", success=True):
    interactive([binary,"ssh-guard",*args],[(b"Type APPLY",answer)],success)
    return observe()["guard"]

assert test_ip not in guard("ban",test_ip,answer=b"CANCEL",success=False)["banned_addresses"]
assert test_ip in guard("ban",test_ip)["banned_addresses"]
assert test_ip in run("fail2ban-client","status","sshd")
def firewall_has_ip():
    return any(test_ip in subprocess.run(args,capture_output=True,text=True).stdout
        for args in (["iptables-save"],["nft","list","ruleset"]))
for _ in range(10):
    if firewall_has_ip(): break
    time.sleep(0.5)
else: raise AssertionError("real firewall rule missing after SSH ban")
assert test_ip not in guard("unban",test_ip)["banned_addresses"]
assert test_ip not in run("fail2ban-client","status","sshd")
for _ in range(10):
    if not firewall_has_ip(): break
    time.sleep(0.5)
else: raise AssertionError("firewall rule remained after SSH unban")
old = jail.read_text()
guard("configure","--max-retry","4","--find-time","300","--ban-time","120","--incremental","true",answer=b"CANCEL",success=False)
assert jail.read_text()==old
new=guard("configure","--max-retry","4","--find-time","300","--ban-time","120","--incremental","true")
assert (new["max_retry"],new["find_time"],new["ban_time"],new["incremental"])==(4,300,120,True),new
assert guard("disable")["state"]=="jail_inactive"
assert guard("enable")["state"]=="active"
assert "maxretry = 4" in jail.read_text()
assert subprocess.run(["systemctl","is-active","--quiet","ssh.service"]).returncode==0
print("Installed Debian SSH guard: root/TTY refusal, cancellation, actual ban/unban, reloadable policy and enable/disable verified")

assert subprocess.run(["systemctl","is-active","--quiet","connect-hub-re-guard.service"]).returncode==0
for _ in range(10):
    if observe()["guard_control_available"]:
        break
    time.sleep(1)
else:
    raise AssertionError("guard socket unavailable")
sock=Path("/run/connect-hub-re-guard/control.sock")
assert sock.stat().st_uid==0 and stat.S_IMODE(sock.stat().st_mode)==0o660
import socket
import struct
# Even root is not the expected panel socket peer. The local terminal
# maintenance command is separate; an arbitrary socket connection is rejected.
with socket.socket(socket.AF_UNIX) as unexpected:
    unexpected.settimeout(3)
    unexpected.connect(str(sock))
    payload=json.dumps({"action":"ban","address":test_ip}).encode()
    try:
        unexpected.sendall(struct.pack("!I",len(payload))+payload)
        assert not unexpected.recv(1)
    except (BrokenPipeError,ConnectionResetError):
        pass
# No ordinary user access to the private Unix socket.
assert subprocess.run(["runuser","-u","re-security-fixture","--","python3","-c",
    "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/run/connect-hub-re-guard/control.sock')"],
    capture_output=True).returncode!=0

def web_change(body, origin_header=origin, expected=200, session=opener):
    req=urllib.request.Request(origin+"/api/v1/security/guard",data=json.dumps(body).encode(),
        headers={"Origin":origin_header,"Content-Type":"application/json"})
    try:
        data=json.load(session.open(req,timeout=65))
        assert expected==200
        return data
    except urllib.error.HTTPError as error:
        assert error.code==expected,(error.code,error.read())
        return None

assert web_change({"action":"ban","address":test_ip},origin_header="https://other.invalid",expected=403) is None
unauth=urllib.request.build_opener(urllib.request.ProxyHandler({}))
assert web_change({"action":"ban","address":test_ip},expected=401,session=unauth) is None
assert web_change({"action":"ban","address":test_ip,"extra":"anything"},expected=422) is None
assert web_change({"action":"ban","address":"127.0.0.1"},expected=409) is None
assert web_change({"action":"ban","address":"::ffff:127.0.0.1"},expected=409) is None
owned=jail.read_text()
jail.write_text(owned+"# external edit fixture\n")
assert web_change({"action":"disable"},expected=409) is None
assert jail.read_text()==owned+"# external edit fixture\n"
jail.write_text(owned)
assert test_ip in web_change({"action":"ban","address":test_ip})["banned_addresses"]
assert test_ip not in web_change({"action":"unban","address":test_ip})["banned_addresses"]
changed=web_change({"action":"configure","max_retry":6,"find_time":240,"ban_time":180,"incremental":False})
assert (changed["max_retry"],changed["find_time"],changed["ban_time"],changed["incremental"])==(6,240,180,False),changed
assert web_change({"action":"disable"})["state"]=="jail_inactive"
assert web_change({"action":"enable"})["state"]=="active"
assert "maxretry = 6" in jail.read_text()
assert subprocess.run(["systemctl","is-active","--quiet","ssh.service"]).returncode==0
print("Installed Debian web SSH guard: exact root-approved private control socket, authenticated same-origin typed ban/unban, config and lifecycle verified")
old_pid=run("systemctl","show","-p","MainPID","--value","connect-hub-re-guard.service").strip()
assert int(old_pid)>0
subprocess.check_call(["systemctl","restart","connect-hub-re.service"])
for _ in range(30):
    new_pid=run("systemctl","show","-p","MainPID","--value","connect-hub-re-guard.service").strip()
    if int(new_pid)>0 and new_pid!=old_pid and sock.exists(): break
    time.sleep(0.25)
else: raise AssertionError("private guard did not restart with the panel")
for _ in range(40):
    try:
        if json.load(opener.open(origin+"/api/v1/health",timeout=1))["storage"]=="ready":break
    except OSError:
        pass
    time.sleep(0.25)
else: raise AssertionError("panel did not recover after restart")
assert web_change({"action":"ban","address":test_ip})["state"]=="active"
assert test_ip not in web_change({"action":"unban","address":test_ip})["banned_addresses"]
assert subprocess.run(["systemctl","is-enabled","--quiet",timer]).returncode==0
print("Installed Debian security lifecycle: security service follows panel restart, actual SSH and jail retained")
