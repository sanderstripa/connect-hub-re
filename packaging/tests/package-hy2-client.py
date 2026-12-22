"""Independent native Hysteria client imports only the issued URI."""
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse

uri = urllib.parse.urlsplit(Path("/fixture/profile").read_text())
assert uri.scheme == "hysteria2" and uri.hostname == "hy2.fixture.invalid" and uri.port == 24443
assert urllib.parse.parse_qs(uri.query) == {"sni":[uri.hostname],"insecure":["0"]}
fixture_ip=os.getenv("CONNECT_HUB_RE_CI_HY2_IP","11.78.1.3")
assert fixture_ip in {"11.78.1.3","11.78.0.4"}
coexist=os.getenv("CONNECT_HUB_RE_CI_COEXIST")=="1"
assert not coexist or fixture_ip=="11.78.0.4"
credential = urllib.parse.unquote(uri.username)
assert len(credential) == 64
proof = b"managed-hy2-independent-traffic"

class TCPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(4096):
                self.request.sendall(data)
        except ConnectionResetError:
            pass

class UDPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(data,self.client_address)

def recv(stream, n):
    result = b""
    while len(result)<n:
        chunk=stream.recv(n-len(result))
        if not chunk: raise EOFError("SOCKS connection closed")
        result+=chunk
    return result

def socks(port, command, address, dest):
    stream = socket.create_connection(("127.0.0.1",port),timeout=4)
    try:
        stream.sendall(b"\x05\x01\x00")
        assert recv(stream,2)==b"\x05\x00"
        stream.sendall(bytes([5,command,0,1])+socket.inet_aton(address)+struct.pack("!H",dest))
        ver,status,res,atyp=recv(stream,4)
        if ver!=5 or status!=0: raise OSError("relay refused")
        if atyp==1: bind=socket.inet_ntoa(recv(stream,4))
        elif atyp==4: bind=socket.inet_ntop(socket.AF_INET6,recv(stream,16))
        else: raise OSError("unexpected SOCKS bind address")
        bound=struct.unpack("!H",recv(stream,2))[0]
        return stream, ("127.0.0.1" if bind in ("0.0.0.0","::") else bind,bound)
    except Exception:
        stream.close()
        raise

def tcp(port, ip, dest):
    try:
        s,_=socks(port,1,ip,dest)
        with s:
            s.sendall(proof)
            return recv(s,len(proof))==proof
    except (OSError, EOFError):
        return False

def udp(port):
    s,relay=socks(port,3,"0.0.0.0",0)
    with s,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as data:
        data.settimeout(4)
        frame=b"\x00\x00\x00\x01"+socket.inet_aton(fixture_ip)+struct.pack("!H",19444)
        data.sendto(frame+proof,relay)
        reply,_=data.recvfrom(1024)
        assert reply==frame+proof

def barrier(stage,other):
    root=Path("/barrier")
    (root/stage).touch(exist_ok=False)
    deadline=time.monotonic()+(30 if os.getenv("CONNECT_HUB_RE_CI_TRIPLE")=="1" else 15)
    required=[other]+(["tuic-"+stage.rsplit("-",1)[1]] if os.getenv("CONNECT_HUB_RE_CI_TRIPLE")=="1" else [])
    while not all((root/item).is_file() for item in required):
        if time.monotonic()>deadline:raise RuntimeError("coexistence barrier timed out")
        time.sleep(.05)

def client(dir,name,port,token,sni,ca):
    config={"server":f"{uri.hostname}:{uri.port}","auth":token,
        "tls":{"sni":sni,"insecure":False},"socks5":{"listen":f"127.0.0.1:{port}","disableUDP":False}}
    if ca: config["tls"]["ca"]=ca
    path=dir/f"{name}.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    proc=subprocess.Popen(["/fixture/hy2-client","client","-c",str(path)],
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(60):
        if proc.poll() is not None: return proc,False
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=.2): return proc,True
        except OSError: time.sleep(.1)
    return proc,False

with tempfile.TemporaryDirectory() as work, \
    socketserver.ThreadingTCPServer((fixture_ip,19443),TCPEcho) as echo, \
    socketserver.ThreadingTCPServer((fixture_ip,19445),TCPEcho) as blocked, \
    socketserver.ThreadingUDPServer((fixture_ip,19444),UDPEcho) as udp_echo:
    for s in (echo,blocked,udp_echo):
        s.daemon_threads=True
        threading.Thread(target=s.serve_forever,daemon=True).start()
    processes=[]
    try:
        p,ready=client(Path(work),"valid",19801,credential,uri.hostname,"/fixture/ca.crt")
        processes.append(p)
        assert ready and tcp(19801,fixture_ip,19443), "independent Hysteria2 TCP failed"
        udp(19801)
        if coexist:
            barrier("hy2-ready","xray-ready")
            assert tcp(19801,fixture_ip,19443)
            udp(19801)
            barrier("hy2-done","xray-done")
            print("Coexistence Hysteria2: repeated native TCP/UDP while both clients alive")
        assert not tcp(19801,fixture_ip,19445), "destination outside exact allowlist accepted"
        # Test private panel port using a real HTTP request, not the echo payload.
        try:
            s,_=socks(19801,1,"127.0.0.1",18080)
            with s:
                s.sendall(b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                assert recv(s,5)!=b"HTTP/", "private panel reached"
        except (OSError,EOFError):
            pass
        for port,name,token,sni,ca in [
            (19802,"bad-token","synthetic-wrong-token",uri.hostname,"/fixture/ca.crt"),
            (19803,"bad-sni",credential,"wrong.fixture.invalid","/fixture/ca.crt"),
            (19804,"bad-ca",credential,uri.hostname,None),
        ]:
            p,ready=client(Path(work),name,port,token,sni,ca)
            processes.append(p)
            if ready: assert not tcp(port,fixture_ip,19443), f"{name} unexpectedly accepted"
    finally:
        for p in processes:
            if p.poll() is None: p.terminate()
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill();p.wait()
        for s in (echo,blocked,udp_echo): s.shutdown()
print("Installed Debian managed Hysteria2: exact profile, independent second-host TCP and UDP, wrong token/name/CA and disallowed targets rejected")
