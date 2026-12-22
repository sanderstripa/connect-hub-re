"""Independent Xray client consuming the exact link issued by the installed panel."""
import base64
import json
import os
import socket
import socketserver
import struct
import threading
from pathlib import Path
import subprocess
import time
import urllib.parse

profile = Path("/fixture/profile").read_text().strip()
protocol = os.environ.get("CONNECT_HUB_RE_CI_PROTOCOL", "vless")
assert protocol in {"vless", "trojan", "vmess"} and profile.startswith(f"{protocol}://")
hostname = "panel.fixture.invalid"
grpc_mode = os.getenv("CONNECT_HUB_RE_CI_GRPC") == "1"
assert not grpc_mode or protocol == "vless"
if protocol == "vmess":
    parsed = json.loads(base64.b64decode(profile.removeprefix("vmess://"), validate=True))
    assert parsed["v"] == "2" and parsed["aid"] == "0" and parsed["scy"] == "auto"
    assert parsed["add"] == hostname
    assert parsed["tls"] == "tls" and parsed["net"] == "ws" and "allowInsecure" not in parsed
    port, path, host, sni = int(parsed["port"]), parsed["path"], parsed["host"], parsed["sni"]
    credential = parsed["id"]
else:
    uri = urllib.parse.urlsplit(profile)
    args = urllib.parse.parse_qs(uri.query)
    assert uri.hostname == hostname and args["security"] == ["tls"] and args["type"] == (["grpc"] if grpc_mode else ["ws"])
    assert "allowInsecure" not in args
    if grpc_mode:
        assert args["serviceName"] == ["connect-re-vless"] and args["mode"] == ["gun"] and args["alpn"] == ["h2"]
        assert "path" not in args and "host" not in args
        port, sni = uri.port, args["sni"][0]
    else:
        port, path, host, sni = uri.port, args["path"][0], args["host"][0], args["sni"][0]
    credential = urllib.parse.unquote(uri.username)
assert port == 18443 and sni == hostname
if not grpc_mode:
    assert path == f"/connect-re/{protocol}" and host == hostname
endpoint = {"address": "11.78.0.2", "port": port}
if protocol in {"vless", "vmess"}:
    if protocol == "vmess":
        authentication = {"id": credential, "alterId": 0, "security": "auto"}
    else:
        authentication = {"id": credential, "encryption": args["encryption"][0]}
    settings = {"vnext": [{**endpoint, "users": [authentication]}]}
    field = "id"
else:
    authentication = {**endpoint, "password": credential}
    settings = authentication
    field = "password"
target = Path("/var/tmp/re-http-target")
target.mkdir()
(target / "proof.txt").write_text("installed-panel-independent-client-proof\n")
config = {
    "inbounds": [{"listen": "127.0.0.1", "port": 19801, "protocol": "socks", "settings": {"auth": "noauth"}}],
    "outbounds": [{"protocol": protocol, "settings": settings, "streamSettings": {
        "network": "grpc" if grpc_mode else "ws", "security": "tls",
        **({"grpcSettings": {"serviceName": "connect-re-vless", "multiMode": False}} if grpc_mode else {"wsSettings": {"path": path, "host": host}}),
        "tlsSettings": {"serverName": sni, "allowInsecure": False,
            **({"alpn":["h2"]} if grpc_mode else {}),
            "certificates": [{"usage": "verify", "certificate": Path("/fixture/ca.crt").read_text().splitlines()}]},
    }}],
}

def expect_bytes(stream, count):
    data = b""
    while len(data) < count:
        block = stream.recv(count - len(data))
        if not block:
            raise EOFError("unexpected client disconnect")
        data += block
    return data


class RelayDenied(Exception):
    pass


def open_relay(port, target_port):
    stream = socket.create_connection(("127.0.0.1", port), timeout=3)
    try:
        stream.sendall(b"\x05\x01\x00")
        assert expect_bytes(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("11.78.0.3") + struct.pack("!H", target_port))
        version, status, _, address_type = expect_bytes(stream, 4)
        assert version == 5
        if status != 0:
            raise RelayDenied(f"SOCKS connection refused: {status}")
        count = {1: 4, 4: 16}.get(address_type)
        if address_type == 3:
            count = expect_bytes(stream, 1)[0]
        assert count is not None
        expect_bytes(stream, count + 2)
        return stream
    except Exception:
        stream.close()
        raise


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while block := self.request.recv(4096):
                self.request.sendall(block)
        except ConnectionResetError:
            pass


def check_expiry():
    deadline = int(Path("/fixture/deadline").read_text())
    assert time.time() + 2 < deadline, "fixture did not open a stream before expiry"
    with socketserver.ThreadingTCPServer(("11.78.0.3", 19444), Echo) as echo:
        worker = threading.Thread(target=echo.serve_forever, daemon=True)
        worker.start()
        try:
            with open_relay(19801, 19444) as stream:
                stream.sendall(b"pre-expiry-proof")
                assert expect_bytes(stream, 16) == b"pre-expiry-proof"
                assert time.time() < deadline
                stream.settimeout(max(2, deadline + 5 - time.time()))
                try:
                    closed = stream.recv(1) == b""
                except ConnectionResetError:
                    closed = True
                assert closed, "stream survived the client expiry"
                assert time.time() >= deadline - 0.25, "stream closed before expiry"
            try:
                with open_relay(19801, 19444) as stream:
                    stream.sendall(b"stale-key-proof")
                    assert expect_bytes(stream, 15) != b"stale-key-proof", "expired key relayed traffic"
            except (RelayDenied, EOFError, ConnectionResetError, BrokenPipeError, TimeoutError):
                pass
            print("Installed Debian expiry: living TLS tunnel closed at deadline; expired key could not relay again")
        finally:
            echo.shutdown()
            worker.join(timeout=3)


def barrier(stage,other):
    root=Path("/barrier")
    (root/stage).touch(exist_ok=False)
    deadline=time.monotonic()+(30 if os.getenv("CONNECT_HUB_RE_CI_TRIPLE")=="1" else 15)
    required=[other]+(["tuic-"+stage.rsplit("-",1)[1]] if os.getenv("CONNECT_HUB_RE_CI_TRIPLE")=="1" else [])
    while not all((root/item).is_file() for item in required):
        if time.monotonic()>deadline:raise RuntimeError("coexistence barrier timed out")
        time.sleep(.05)

def fetch(port, addr):
    return subprocess.run(["curl", "--noproxy", "", "--proxy", f"socks5://127.0.0.1:{port}",
        "-fsS", "--max-time", "3", addr], text=True, capture_output=True)

good = Path("/var/tmp/re-client-good.json")
good.write_text(json.dumps(config))
config["inbounds"][0]["port"] = 19802
authentication[field] = "cec084ce-f2da-4a2d-b58c-ba94194eb78a"
bad = Path("/var/tmp/re-client-bad.json")
bad.write_text(json.dumps(config))
extra = []
expiry_fixture = os.getenv("CONNECT_HUB_RE_CI_TEST_EXPIRY") == "1"
if expiry_fixture:
    assert protocol == "vless"
    active_uri = urllib.parse.urlsplit(Path("/fixture/survivor").read_text().strip())
    assert (active_uri.scheme, active_uri.hostname, active_uri.port, active_uri.path, active_uri.query) == (
        uri.scheme, uri.hostname, uri.port, uri.path, uri.query
    )
    surviving_key = urllib.parse.unquote(active_uri.username)
    assert surviving_key != credential
    config["inbounds"][0]["port"] = 19803
    authentication[field] = surviving_key
    survivor = Path("/var/tmp/re-client-survivor.json")
    survivor.write_text(json.dumps(config))
    extra.append(survivor)
processes = []
try:
    processes.append(subprocess.Popen(["python3", "-m", "http.server", "19443", "--bind", "11.78.0.3", "--directory", str(target)]))
    for file in [good, bad, *extra]:
        processes.append(subprocess.Popen(["/usr/local/bin/xray", "run", "-c", str(file)]))
    address = "http://11.78.0.3:19443/proof.txt"
    for _ in range(20):
        if fetch(19801, address).stdout.strip() == "installed-panel-independent-client-proof":
            break
        time.sleep(0.5)
    else:
        raise AssertionError("installed panel did not relay traffic from separate host")
    assert all(process.poll() is None for process in processes)
    if os.getenv("CONNECT_HUB_RE_CI_COEXIST")=="1":
        assert grpc_mode and protocol=="vless"
        barrier("xray-ready","hy2-ready")
        assert fetch(19801,address).stdout.strip()=="installed-panel-independent-client-proof"
        barrier("xray-done","hy2-done")
        print("Coexistence Xray: repeated native gRPC TCP while both clients alive")
    assert fetch(19802, address).returncode != 0, "wrong fixture credential relayed traffic"
    print(f"Installed Debian {protocol}: trusted TLS, second host traffic, wrong credential rejected")
    if grpc_mode:
        # The installed panel's private backend remains denied by the same
        # default Xray safety policy. This is only this disposable guest.
        assert fetch(19801, "http://127.0.0.1:18080/api/v1/health").returncode != 0
        print("Installed Debian VLESS gRPC: fixed trusted HTTP/2 edge, exact imported profile, real second-host TCP, wrong credential and private backend rejected")
    if expiry_fixture:
        check_expiry()
        for _ in range(10):
            if fetch(19803, address).stdout.strip() == "installed-panel-independent-client-proof":
                break
            time.sleep(0.25)
        else:
            raise AssertionError("unexpired client could not reconnect after expiry")
        # Confirm the expired credential is still denied after recovery.
        assert fetch(19801, address).returncode != 0, "expired key relayed after recovery"
        print("Installed Debian expiry: the still-valid key reconnected; expired key remained denied")
finally:
    for process in processes:
        process.terminate()
    for process in processes:
        process.wait(timeout=10)
