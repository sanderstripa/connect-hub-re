"""Native pinned TUIC client, isolated second host, exact generated profiles."""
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
triple=os.getenv("CONNECT_HUB_RE_CI_TRIPLE")=="1"
fixture_ip="11.78.0.5" if triple else "11.78.2.3"
blocked_ip="11.78.0.6" if triple else "11.78.2.4"
server_port=24444 if triple else 24443
proof=b"managed-tuic-independent-traffic"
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
        assert reply[0:4]==b"\x00\x00\x00\x01" and reply[10:]==proof

def launch(config,name,port,work):
    p=Path(work)/f"{name}.json"
    fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as f:json.dump(config,f)
    child=subprocess.Popen(["/fixture/client","-c",str(p)],cwd=work,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(100):
        if child.poll() is not None:break
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=.2):return child
        except OSError:time.sleep(.1)
    child.kill();child.wait()
    raise RuntimeError("native TUIC client did not open local SOCKS")
def terminate(child):
    if child.poll() is None:child.terminate()
    try:child.wait(timeout=3)
    except subprocess.TimeoutExpired:child.kill();child.wait()
def profile(mode,port):
    data=json.loads(Path(f"/fixture/{mode}.json").read_text())
    uri=urllib.parse.urlsplit(data["link"])
    assert uri.scheme=="tuic" and uri.hostname=="tuic.fixture.invalid" and uri.port==server_port
    q=urllib.parse.parse_qs(uri.query)
    assert q["allow_insecure"]==["0"] and q["disable_sni"]==["0"] and q["udp_relay_mode"]==[mode]
    config=data["config"]
    assert config["server"]==f"tuic.fixture.invalid:{server_port}" and config["tls"]["skip_cert_verify"] is False
    assert config["uuid"]==uri.username and config["password"]==urllib.parse.unquote(uri.password)
    assert config["udp_relay_mode"]==mode and config["zero_rtt_handshake"] is False
    config["tls"]["certificates"]=["/fixture/ca.crt"]
    config["tls"]["disable_native_certs"]=True
    config["local"]["server"]=f"127.0.0.1:{port}"
    return config
with socketserver.ThreadingTCPServer((fixture_ip,19443),TCPEcho) as echo, \
     socketserver.ThreadingUDPServer((fixture_ip,19444),UDPEcho) as udp_echo, tempfile.TemporaryDirectory() as work:
    for s in (echo,udp_echo):threading.Thread(target=s.serve_forever,daemon=True).start()
    # Disallowed third host is independently reachable directly to this client.
    for _ in range(30):
        try:
            with socket.create_connection((blocked_ip,19443),timeout=1) as direct:
                direct.sendall(proof);assert recv(direct,len(proof))==proof
            break
        except OSError:time.sleep(.2)
    else:raise RuntimeError("unlisted-host fixture was not directly reachable")
    if triple:
        # Keep both native clients alive through a three-way barrier.
        active=[]
        def barrier(stage):
            root=Path("/barrier")
            (root/("tuic-"+stage)).touch(exist_ok=False)
            deadline=time.monotonic()+30
            while not all((root/(peer+"-"+stage)).is_file() for peer in ("xray","hy2")):
                if time.monotonic()>deadline:raise RuntimeError("three-engine fixture barrier timed out")
                time.sleep(.05)
        try:
            for mode,port in (("native",19801),("quic",19802)):
                child=launch(profile(mode,port),mode,port,work)
                active.append((child,port))
                assert tcp(port,fixture_ip,19443)
                udp(port)
            barrier("ready")
            for child,port in active:
                assert child.poll() is None and tcp(port,fixture_ip,19443)
                udp(port)
            barrier("done")
            for _,port in active:
                assert not tcp(port,blocked_ip,19443)
                assert not tcp(port,"127.0.0.1",19445)
            print("Coexistence TUIC: repeated TCP and both UDP modes while all three engines relay")
        finally:
            for child,_ in active:terminate(child)
    else:
        for mode,port in (("native",19801),("quic",19802)):
            config=profile(mode,port)
            child=launch(config,mode,port,work)
            try:
                assert tcp(port,fixture_ip,19443),f"TUIC TCP failed: {mode}"
                udp(port)
                assert not tcp(port,blocked_ip,19443),"unlisted destination host accepted"
                assert not tcp(port,"127.0.0.1",19445),"loopback destination accepted"
            finally:terminate(child)
    for port,name in enumerate(("bad-password","wrong-name","untrusted-ca"),19803):
        config=profile("native",port)
        if name=="bad-password":config["password"]="wrong-fixture-password"
        elif name=="wrong-name":config["tls"]["sni"]="wrong.fixture.invalid"
        else:
            config["tls"]["certificates"]=[]
            config["tls"]["disable_native_certs"]=False
        child=launch(config,name,port,work)
        try:assert not tcp(port,fixture_ip,19443),f"{name} unexpectedly authenticated"
        finally:terminate(child)
print("Installed Debian managed TUIC: independent TCP and both UDP modes, unlisted/loopback hosts and invalid trust/credentials rejected")
