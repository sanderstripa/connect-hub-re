"""One-command install of exact release bytes on a disposable offline Debian guest.

The candidate is not yet a public release. The TLS fixture serves the exact
verified build and pinned guide under the literal HTTPS URLs of the new
launcher. No test URLs, trust overrides or fixture switches in install.sh.
"""
import hashlib
import json
import time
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

version = pin("release_version", r"(?:1\.0\.[123456789]|1\.1\.[0123456])")
arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
assert arch in {"amd64", "arm64"}
package_name = f"connect-hub-re_{arch}.deb"
source = pin("source_rev", "[a-f0-9]{40}")
guide_rev = pin("guided_rev", "[a-f0-9]{40}")
package_sha = pin(f"package_sha_{arch}" if version in {"1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.1.0", "1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6"} else "package_sha", "[a-f0-9]{64}")
guide_sha = pin("guided_sha", "[a-f0-9]{64}")
pkg = (fixture / package_name).read_bytes()
guide = (fixture / "install-guided.sh").read_bytes()
assert hashlib.sha256(pkg).hexdigest() == package_sha
assert hashlib.sha256(guide).hexdigest() == guide_sha
assert subprocess.check_output(["dpkg-deb", "-f", str(fixture / package_name), "Version"], text=True).strip() == version
assert subprocess.check_output(["sh", "-ec",
    'dpkg-deb --fsys-tarfile "$1" | tar -xOf - ./usr/share/connect-hub-re/BUILD_SOURCE',
    "fixture", str(fixture / package_name)], text=True).strip() == source

root = Path("/tmp/chre-install-release-fixture")
root.mkdir(mode=0o700)
hosts = ["github.com", "release-assets.githubusercontent.com", "raw.githubusercontent.com"]
domain_fixture = os.getenv("CONNECT_HUB_RE_CI_DOMAIN") == "1"
panel_host = "panel.example.test" if domain_fixture else "192.0.2.10"
if domain_fixture:
    hosts.append(panel_host)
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
if domain_fixture:
    cert_dir = Path("/etc/letsencrypt/live") / panel_host
    cert_dir.mkdir(parents=True, mode=0o700)
    subprocess.check_call(["install", "-m", "0600", str(root/"server.crt"), str(cert_dir/"fullchain.pem")])
    subprocess.check_call(["install", "-m", "0600", str(root/"server.key"), str(cert_dir/"privkey.pem")])
with Path("/etc/hosts").open("a") as f:
    f.write("\n127.0.0.1 " + " ".join(hosts) + "\n")

package_path = f"/sanderstripa/connect-hub-re/releases/download/v{version}/{package_name}"
guide_path = f"/sanderstripa/connect-hub-re/{guide_rev}/packaging/debian/install.sh"
asset_path = f"/fixture/{package_name}"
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
            # Curl/OpenSSL in Ubuntu 22.04 requires an explicitly framed
            # empty redirect body rather than reading to a TLS EOF.
            self.send_header("Content-Length", "0")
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
        CONNECT_HUB_RE_CI_COMPLETE_INSTALL=os.getenv("CONNECT_HUB_RE_CI_COMPLETE_INSTALL", "1"),CONNECT_HUB_RE_CI_EXPECTED_VERSION=version,
        CONNECT_HUB_RE_CI_HOST=panel_host)
    if domain_fixture: env["CONNECT_HUB_RE_CI_CA"] = "/etc/ssl/certs/ca-certificates.crt"
    subprocess.check_call(["python3","/packaging/guided-smoke.py"],env=env)
    assert observed == ["redirect","package","guide"],observed
    if version in {"1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.1.0", "1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6"}:
        vendor = Path("/usr/share/connect-hub-re/vendor/caddy")
        installed = Path("/usr/lib/connect-hub-re/caddy")
        assert hashlib.sha256(installed.read_bytes()).digest() == hashlib.sha256(vendor.read_bytes()).digest()
        assert subprocess.check_output([installed, "version"], text=True).startswith("v2.11.9")
        assert Path("/usr/share/connect-hub-re/vendor/CADDY-LICENSE").is_file()
    if version in {"1.1.0","1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6"}:
        subprocess.check_call(["systemctl","is-active","--quiet","connect-hub-re-updates.service"])
        snapshot = Path("/var/lib/connect-hub-re-updates/state.json")
        for _ in range(20):
            if snapshot.is_file(): break
            time.sleep(1)
        state = json.loads(snapshot.read_text())
        assert state["control_available"] and state["architecture"] == arch, state
        assert state["release"]["installed"] == version, state
    cert = "/etc/ssl/certs/ca-certificates.crt" if domain_fixture else "/var/lib/connect-hub-re/tls/cert.pem"
    subprocess.check_call(["curl","--noproxy","*","-fsS","--cacert",cert,
        "--connect-to",f"{panel_host}:18443:127.0.0.1:18443",f"https://{panel_host}:18443/api/v1/health"])
    print("Release bootstrap: exact verified candidate bytes, real HTTPS redirect/download, selected host settings, no manual recovery")
finally:
    server.shutdown()
