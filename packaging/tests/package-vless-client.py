"""Independent Xray client consuming the exact link issued by the installed panel."""
import base64
import json
import os
from pathlib import Path
import subprocess
import time
import urllib.parse

profile = Path("/fixture/profile").read_text().strip()
protocol = os.environ.get("CONNECT_HUB_RE_CI_PROTOCOL", "vless")
assert protocol in {"vless", "trojan", "vmess"} and profile.startswith(f"{protocol}://")
hostname = "panel.fixture.invalid"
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
    assert uri.hostname == hostname and args["security"] == ["tls"] and args["type"] == ["ws"]
    assert "allowInsecure" not in args
    port, path, host, sni = uri.port, args["path"][0], args["host"][0], args["sni"][0]
    credential = urllib.parse.unquote(uri.username)
assert port == 18443 and path == f"/connect-re/{protocol}" and host == sni == hostname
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
        "network": "ws", "security": "tls",
        "wsSettings": {"path": path, "host": host},
        "tlsSettings": {"serverName": sni, "allowInsecure": False,
            "certificates": [{"usage": "verify", "certificate": Path("/fixture/ca.crt").read_text().splitlines()}]},
    }}],
}

def fetch(port, addr):
    return subprocess.run(["curl", "--noproxy", "", "--proxy", f"socks5://127.0.0.1:{port}",
        "-fsS", "--max-time", "3", addr], text=True, capture_output=True)

good = Path("/var/tmp/re-client-good.json")
good.write_text(json.dumps(config))
config["inbounds"][0]["port"] = 19802
authentication[field] = "cec084ce-f2da-4a2d-b58c-ba94194eb78a"
bad = Path("/var/tmp/re-client-bad.json")
bad.write_text(json.dumps(config))
processes = []
try:
    processes.append(subprocess.Popen(["python3", "-m", "http.server", "19443", "--bind", "11.78.0.3", "--directory", str(target)]))
    for file in [good, bad]:
        processes.append(subprocess.Popen(["/usr/local/bin/xray", "run", "-c", str(file)]))
    address = "http://11.78.0.3:19443/proof.txt"
    for _ in range(20):
        if fetch(19801, address).stdout.strip() == "installed-panel-independent-client-proof":
            break
        time.sleep(0.5)
    else:
        raise AssertionError("installed panel did not relay traffic from separate host")
    assert all(process.poll() is None for process in processes)
    assert fetch(19802, address).returncode != 0, "wrong fixture credential relayed traffic"
    print(f"Installed Debian {protocol}: trusted TLS, second host traffic, wrong credential rejected")
finally:
    for process in processes:
        process.terminate()
    for process in processes:
        process.wait(timeout=10)
