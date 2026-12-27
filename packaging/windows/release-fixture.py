"""Disposable WSL HTTPS origin for exact unpublished release candidates."""
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl, subprocess, hashlib, re
root=Path("/var/tmp/chre-win-fixture")
assert root.is_dir()
routes={}
for pin in root.glob("*.pin"):
    version,source,amd,arm,guide=pin.read_text().split()
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",version)
    pkg=root/f"{version}.deb"
    installer=root/f"{version}.sh"
    for path,digest in [(pkg,amd),(installer,guide)]:
        assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
    routes[("github.com",f"/sanderstripa/connect-hub-re/releases/download/v{version}/connect-hub-re_amd64.deb")]=pkg
    routes[("raw.githubusercontent.com",f"/sanderstripa/connect-hub-re/{source}/packaging/debian/install.sh")]=installer
def openssl(*args):
    subprocess.check_call(["openssl",*args],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Disposable Windows Fixture CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.crt")
openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=github.com","-keyout","server.key","-out","server.csr")
(root/"server.ext").write_text("subjectAltName=DNS:github.com,DNS:raw.githubusercontent.com\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
openssl("x509","-req","-days","1","-in","server.csr","-CA","ca.crt","-CAkey","ca.key","-CAcreateserial","-extfile","server.ext","-out","server.crt")
subprocess.check_call(["install","-m","0644",str(root/"ca.crt"),"/usr/local/share/ca-certificates/chre-windows-fixture.crt"])
subprocess.check_call(["update-ca-certificates"],stdout=subprocess.DEVNULL)
with Path("/etc/hosts").open("a") as f:f.write("\n127.0.0.1 github.com raw.githubusercontent.com\n")
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def do_GET(self):
        path=routes.get((self.headers.get("Host"),self.path))
        if not path:return self.send_error(404)
        self.send_response(200);self.send_header("Content-Length",str(path.stat().st_size));self.end_headers()
        with path.open("rb") as f:
            while chunk:=f.read(262144):self.wfile.write(chunk)
server=ThreadingHTTPServer(("127.0.0.1",443),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(root/"server.crt",root/"server.key")
server.socket=ctx.wrap_socket(server.socket,server_side=True)
(root/"ready").touch()
server.serve_forever()
