"""Verify retained lower bounds and new observed bytes after actual expiry recovery."""
import json
import os
from pathlib import Path
import ssl
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
assert os.geteuid() == 0
assert Path("/proc/1/comm").read_text().strip() == "systemd"
path = Path("/var/tmp/re-ci-usage-session")
try:
    fixture = json.loads(path.read_text())
finally:
    path.unlink(missing_ok=True)
context = ssl.create_default_context(cafile="/fixture/ca.crt")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
base = "https://panel.fixture.invalid:18443/api/v1/runtime/xray/"
def fetch(endpoint):
    request = urllib.request.Request(base + endpoint, headers={"Cookie": fixture["cookie"]})
    with opener.open(request, timeout=8) as response:
        return json.load(response)

original = {r["client_id"]: r for r in fixture["rows"]}
end = time.monotonic() + 20
while True:
    try:
        current = fetch("usage")
    except urllib.error.HTTPError as error:
        assert error.code == 409 and time.monotonic() < end
        time.sleep(0.25)
        continue
    assert current and current["generation"] != fixture["generation"]
    saved = {r["client_id"]:r for r in fetch("observed-usage")}
    assert set(original) <= set(saved)
    for cid, row in original.items():
        assert saved[cid]["uplink_observed"] >= row["uplink_observed"]
        assert saved[cid]["downlink_observed"] >= row["downlink_observed"]
    if any(row["client_id"] in original and row["uplink_bytes"] and row["downlink_bytes"]
           and saved[row["client_id"]]["uplink_observed"] >= original[row["client_id"]]["uplink_observed"] + row["uplink_bytes"]
           and saved[row["client_id"]]["downlink_observed"] >= original[row["client_id"]]["downlink_observed"] + row["downlink_bytes"]
           for row in current["clients"]):
        break
    assert time.monotonic() < end, "new generation bytes were not persisted"
    time.sleep(0.25)
print("Installed Debian observed Xray usage: retained prior lower bound and added new generation traffic after expiry recovery")
