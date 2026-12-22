"""Provision separate worker in the trusted HTTPS gRPC fixture only."""
import os
from pathlib import Path
import json
import subprocess
import time

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
assert os.getenv("CONNECT_HUB_RE_CI_COEXIST")=="1"
assert os.geteuid()==0
assert Path("/proc/1/comm").read_text().strip()=="systemd"
panel="connect-hub-re.service"
https="connect-hub-re-https.service"
worker_name="connect-hub-re-hy2"
worker="re-ci-hy2-worker.service"
private=Path("/etc/connect-hub-re/hy2")
control=Path("/run/connect-hub-re-hy2/control.sock")

def command(*args):subprocess.run(args,check=True,stdout=subprocess.DEVNULL)
def prop(unit,field):return subprocess.check_output(["systemctl","show","-p",field,"--value",unit],text=True).strip()
# The Xray service retains the already-verified trusted publication policy.
dropin=prop(panel,"DropInPaths")
assert dropin=="/etc/systemd/system/connect-hub-re.service.d/30-published-vless.conf"
old=Path(dropin).read_bytes()
command("useradd","--system","--user-group","--no-create-home","--shell","/usr/sbin/nologin",worker_name)
command("install","-d","-m","0750","-g",worker_name,str(private))
command("install","-m","0755","/fixture/coexist-shoes","/usr/lib/connect-hub-re/shoes")
command("install","-m","0640","-g",worker_name,"/fixture/coexist-server.key",str(private/"server.key"))
command("install","-m","0644","/fixture/coexist-fullchain.pem",str(private/"server.pem"))
policy=private/"publication.json"
policy.write_text(json.dumps({"listen":"11.78.0.2:24443","sni":"hy2.fixture.invalid",
    "destinations":["11.78.0.4:19443","11.78.0.4:19444"],"peers":["11.78.0.4"]}))
policy.chmod(0o644)
command("install","-m","0644","/fixture/coexist-ca.crt","/usr/local/share/ca-certificates/re-coexist-hy2.crt")
command("update-ca-certificates")
command("systemd-run","--collect","--unit="+worker,
    "--property=Type=exec","--property=User="+worker_name,"--property=Group="+worker_name,
    "--property=SupplementaryGroups=connect-hub-re",
    "--property=RuntimeDirectory=connect-hub-re-hy2","--property=RuntimeDirectoryMode=0750",
    "--property=UMask=0077","--property=NoNewPrivileges=yes","--property=PrivateTmp=yes",
    "--property=ProtectSystem=strict","--property=ProtectHome=yes",
    "--property=PrivateDevices=yes","--property=ProtectKernelTunables=yes","--property=ProtectKernelModules=yes",
    "--property=ProtectControlGroups=yes","--property=RestrictSUIDSGID=yes",
    "--property=CapabilityBoundingSet=","--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "--property=IPAddressDeny=any","--property=IPAddressAllow=11.78.0.4/32",
    "/usr/lib/connect-hub-re/connect-hub","serve-hy2-worker")
for _ in range(80):
    if control.exists() and control.stat().st_mode&0o777==0o660:break
    time.sleep(.25)
else:raise RuntimeError("coexistence worker socket did not become ready")
command("systemctl","stop",https,panel)
with Path("/etc/connect-hub-re/environment").open("a") as f:f.write("CONNECT_HUB_HY2_WORKER=true\n")
command("systemctl","start",panel,https)
assert prop(panel,"DropInPaths")==dropin and Path(dropin).read_bytes()==old
assert prop(panel,"ControlGroup")!=prop(worker,"ControlGroup")
assert subprocess.run(["runuser","-u","connect-hub-re","--","test","-r",str(private/"server.key")]).returncode!=0
print("Trusted Debian coexistence fixture: separate worker cgroup and dedicated key, unchanged Xray service network policy")
