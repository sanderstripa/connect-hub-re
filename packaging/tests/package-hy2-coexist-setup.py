"""Exercise the installed separate-worker root operator setup in the trusted gRPC fixture."""
import os
from pathlib import Path
import json
import pty
import select
import subprocess
import time

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
assert os.getenv("CONNECT_HUB_RE_CI_COEXIST")=="1"
assert os.geteuid()==0
assert Path("/proc/1/comm").read_text().strip()=="systemd"
panel="connect-hub-re.service"
https="connect-hub-re-https.service"
worker_name="connect-hub-re-hy2"
worker="connect-hub-re-hy2.service"
private=Path("/etc/connect-hub-re/hy2")
control=Path("/run/connect-hub-re-hy2/control.sock")

def command(*args):subprocess.run(args,check=True,stdout=subprocess.DEVNULL)
def prop(unit,field):return subprocess.check_output(["systemctl","show","-p",field,"--value",unit],text=True).strip()
# The Xray service retains the already-verified trusted publication policy.
dropin=prop(panel,"DropInPaths")
assert dropin=="/etc/systemd/system/connect-hub-re.service.d/30-published-vless.conf"
old=Path(dropin).read_bytes()
policy=Path("/var/tmp/re-coexist-policy.json")
policy.write_text(json.dumps({"listen":"11.78.0.2:24443","sni":"hy2.fixture.invalid",
    "destinations":["11.78.0.4:19443","11.78.0.4:19444"],"peers":["11.78.0.4"]}))
policy.chmod(0o600)
env_path=Path("/etc/connect-hub-re/environment")
env=env_path.read_bytes()
pid_before=prop(panel,"MainPID")
front_before=prop(https,"MainPID")
worker_unit=Path("/etc/systemd/system/"+worker)
worker_drop=Path(str(worker_unit)+".d/30-policy.conf")
panel_dep=Path("/etc/systemd/system/connect-hub-re.service.d/40-hy2-worker.conf")
setup="/usr/lib/connect-hub-re/setup-hy2-worker.sh"

def configure(answer, key="/fixture/coexist-server.key", success=False):
    pid,fd=pty.fork()
    if pid==0:
        os.execv(setup,[setup,"--policy",str(policy),"--certificate","/fixture/coexist-fullchain.pem",
            "--key",key,"--engine-archive","/fixture/coexist-shoes.tar.gz"])
    try:
        log=b""
        deadline=time.monotonic()+40
        while b"ENABLE:" not in log:
            if time.monotonic()>deadline:raise RuntimeError("worker setup confirmation not seen")
            if select.select([fd],[],[],.2)[0]:
                try:log+=os.read(fd,4096)
                except OSError:raise RuntimeError("worker setup failed before prompt: "+log[-1600:].decode(errors="replace")) from None
        os.write(fd,answer+b"\n")
        deadline=time.monotonic()+70
        while time.monotonic()<deadline:
            result=os.waitpid(pid,os.WNOHANG)
            if result[0]:
                code=os.waitstatus_to_exitcode(result[1])
                assert (code==0)==success, f"worker setup {code}: {log[-1600:].decode(errors='replace')}"
                return
            if select.select([fd],[],[],.2)[0]:
                try:log+=os.read(fd,4096)
                except OSError:time.sleep(.1)
        raise RuntimeError("worker setup did not exit")
    finally:os.close(fd)

def unchanged():
    assert prop(panel,"MainPID")==pid_before and prop(https,"MainPID")==front_before
    assert env_path.read_bytes()==env
    assert Path(dropin).read_bytes()==old and prop(panel,"DropInPaths")==dropin
    assert not any(p.exists() for p in (private,worker_unit,worker_drop,panel_dep,Path("/usr/lib/connect-hub-re/shoes")))
    assert subprocess.run(["getent","passwd",worker_name],stdout=subprocess.DEVNULL).returncode!=0
    assert subprocess.run(["getent","group",worker_name],stdout=subprocess.DEVNULL).returncode!=0

configure(b"CANCEL")
unchanged()
# Verify failure cleanup before enabling any service; no CA is added by setup.
configure(b"ENABLE")
unchanged()
command("install","-m","0644","/fixture/coexist-ca.crt","/usr/local/share/ca-certificates/re-coexist-hy2.crt")
command("update-ca-certificates")
configure(b"ENABLE",key="/fixture/key.pem")
unchanged()
configure(b"ENABLE",success=True)
assert env_path.read_bytes()==env+b"CONNECT_HUB_HY2_WORKER=true\n"
assert prop(panel,"DropInPaths")==dropin+" "+str(panel_dep) and Path(dropin).read_bytes()==old
assert prop(panel,"ControlGroup")!=prop(worker,"ControlGroup")
assert "IPAddressDeny=any\n" in worker_unit.read_text()
assert worker_drop.read_text().endswith("IPAddressAllow=11.78.0.4/32\n")
assert "11.78.0.4" in prop(worker,"IPAddressAllow")
assert control.exists() and control.stat().st_mode&0o777==0o660
assert subprocess.run(["runuser","-u","connect-hub-re","--","test","-r",str(private/"server.key")]).returncode!=0
# A full stop then start exercises ordering and readiness, without prestarting
# the worker in the fixture. The panel must pull it in via the packaged drop-in.
command("systemctl","stop",https,panel,worker)
command("systemctl","start",panel,https)
command("systemctl","is-active","--quiet",worker)
assert control.exists() and control.stat().st_mode&0o777==0o660
print("Trusted Debian packaged worker setup: cancellation, trust failure and mismatched key preserved prior service; dependency start verified")
print("Trusted Debian coexistence fixture: separate worker cgroup and dedicated key, unchanged Xray service network policy")
