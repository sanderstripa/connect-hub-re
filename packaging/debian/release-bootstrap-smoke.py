"""One-command install of exact release bytes on a disposable offline Debian guest.

The candidate is not yet a public release. The TLS fixture serves the exact
verified build and pinned guide under the literal HTTPS URLs of the new
launcher. No test URLs, trust overrides or fixture switches in install.sh.
"""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import ssl
import subprocess
import threading
import urllib.parse

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0 and Path("/proc/1/comm").read_text().strip() == "systemd"
assert Path("/sys/class/net").is_dir() and sorted(p.name for p in Path("/sys/class/net").iterdir()) == ["lo"]

fixture = Path("/fixture")
bootstrap = Path("/bootstrap.sh").read_text()
def pin(name, pattern):
    m = re.search(rf"^{name}=({pattern})$", bootstrap, re.MULTILINE)
    assert m, name
    return m[1]

version = pin("release_version", r"1\.0\.[1234]")
source = pin("source_rev", "[a-f0-9]{40}")
guide_rev = pin("guided_rev", "[a-f0-9]{40}")
package_sha = pin("package_sha", "[a-f0-9]{64}")
guide_sha = pin("guided_sha", "[a-f0-9]{64}")
pkg = (fixture / "connect-hub-re_amd64.deb").read_bytes()
guide = (fixture / "install-guided.sh").read_bytes()
assert hashlib.sha256(pkg).hexdigest() == package_sha
assert hashlib.sha256(guide).hexdigest() == guide_sha
assert subprocess.check_output(["dpkg-deb", "-f", str(fixture / "connect-hub-re_amd64.deb"), "Version"], text=True).strip() == version
assert subprocess.check_output(["sh", "-ec",
    'dpkg-deb --fsys-tarfile "$1" | tar -xOf - ./usr/share/connect-hub-re/BUILD_SOURCE',
    "fixture", str(fixture / "connect-hub-re_amd64.deb")], text=True).strip() == source

root = Path("/tmp/chre-install-release-fixture")
root.mkdir(mode=0o700)
hosts = ["github.com", "release-assets.githubusercontent.com", "raw.githubusercontent.com"]
def openssl(*args):
    subprocess.check_call(["openssl", *args], cwd=root,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Disposable Release Fixture CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout","ca.key","-out","ca.crt")
openssl("req","-new","-newkey","rsa:2048","-nodes",
        "-subj","/CN=github.com","-keyout","server.key","-out","server.csr")
(root/"server.ext").write_text("subjectAltName="+",".join("DNS:"+host for host in hosts)+"\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
openssl("x509","-req","-days","1","-in","server.csr","-CA","ca.crt","-CAkey","ca.key",
        "-CAcreateserial","-extfile","server.ext","-out","server.crt")
subprocess.check_call(["install","-m","0644",str(root/"ca.crt"),"/usr/local/share/ca-certificates/chre-release-fixture.crt"])
subprocess.check_call(["update-ca-certificates"],stdout=subprocess.DEVNULL)
with Path("/etc/hosts").open("a") as f:
    f.write("\n127.0.0.1 " + " ".join(hosts) + "\n")

package_path = f"/sanderstripa/connect-hub-re/releases/download/v{version}/connect-hub-re_amd64.deb"
guide_path = f"/sanderstripa/connect-hub-re/{guide_rev}/packaging/debian/install.sh"
asset_path = "/fixture/connect-hub-re_amd64.deb"
observed = []
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass
    def do_GET(self):
        host = self.headers.get("Host", "")
        path = urllib.parse.urlsplit(self.path).path
        if host == "github.com" and path == package_path:
            observed.append("redirect")
            self.send_response(302)
            self.send_header("Location","https://release-assets.githubusercontent.com"+asset_path)
            self.end_headers()
            return
        if host == "release-assets.githubusercontent.com" and path == asset_path:
            observed.append("package")
            payload = pkg
        elif host == "raw.githubusercontent.com" and path == guide_path:
            observed.append("guide")
            payload = guide
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

server = ThreadingHTTPServer(("127.0.0.1",443),Handler)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(root/"server.crt",root/"server.key")
server.socket = tls.wrap_socket(server.socket,server_side=True)
threading.Thread(target=server.serve_forever,daemon=True).start()
try:
    # Documentation-only address, distinct from the health probe socket.
    subprocess.check_call(["ip","addr","add","192.0.2.10/32","dev","lo"])
    subprocess.run(["systemctl","stop","caddy.service","fail2ban.service"],check=False,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.check_call(["install","-d","-m","0755","/run/sshd"])
    env = {key:value for key,value in os.environ.items() if key.lower() not in ("http_proxy","https_proxy","all_proxy","no_proxy")}
    env.update(CONNECT_HUB_RE_CI_BOOTSTRAP="/bootstrap.sh",
        CONNECT_HUB_RE_CI_COMPLETE_INSTALL="1",CONNECT_HUB_RE_CI_EXPECTED_VERSION=version,
        CONNECT_HUB_RE_CI_HOST="192.0.2.10")
    subprocess.check_call(["python3","/packaging/guided-smoke.py"],env=env)
    assert observed == ["redirect","package","guide"],observed
    subprocess.check_call(["curl","--noproxy","*","-fsS","--cacert","/var/lib/connect-hub-re/tls/cert.pem",
        "--connect-to","192.0.2.10:18443:127.0.0.1:18443","https://192.0.2.10:18443/api/v1/health"])
    print("Release bootstrap: exact verified candidate bytes, real HTTPS redirect/download, selected host settings, no manual recovery")
finally:
    server.shutdown()
