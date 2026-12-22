"""Read the actual installed HTTPS panel's counters after external CI traffic."""
import json
import os
from pathlib import Path
import ssl
import time
import urllib.request
import urllib.error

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
url = "https://panel.fixture.invalid:18443/api/v1/runtime/xray/usage"
expected = {(entry["connection_id"], entry["client_id"]) for entry in fixture["entries"]}

def read():
    request = urllib.request.Request(url, headers={"Cookie": fixture["cookie"]})
    until = time.monotonic() + 6
    while True:
        try:
            with opener.open(request, timeout=8) as response:
                assert response.headers["Cache-Control"] == "no-store"
                data = json.load(response)
            break
        except urllib.error.HTTPError as error:
            assert error.code == 409 and time.monotonic() < until
            time.sleep(0.1)
    assert data["generation"] == fixture["generation"], "engine restarted before accounting check"
    rows = {(row["connection_id"], row["client_id"]): row for row in data["clients"]}
    assert len(rows) == len(expected) + 1
    assert {key for key in rows if key[1] != fixture["unobserved"]} == expected
    for row in rows.values():
        assert set(row) == {"connection_id", "client_id", "connection_name", "client_name", "uplink_bytes", "downlink_bytes"}
    return rows

end = time.monotonic() + 8
while True:
    rows = read()
    if all(rows[key]["uplink_bytes"] and rows[key]["downlink_bytes"] for key in expected):
        break
    assert time.monotonic() < end, "traffic bytes not observed for every client"
    time.sleep(0.25)
untouched = next(row for key, row in rows.items() if key[1] == fixture["unobserved"])
assert not untouched["uplink_bytes"] and not untouched["downlink_bytes"]
assert read() == rows, "read-only statistics query changed totals"
print("Installed Debian private Xray usage: authenticated real bytes for VLESS, Trojan and VMess; untouched client and repeated read verified")

observed_url = "https://panel.fixture.invalid:18443/api/v1/runtime/xray/observed-usage"
try:
    opener.open(observed_url, timeout=5).close()
except urllib.error.HTTPError as error:
    assert error.code == 401
else:
    raise AssertionError("saved observations exposed without session")

def observed():
    request = urllib.request.Request(observed_url, headers={"Cookie": fixture["cookie"]})
    with opener.open(request, timeout=8) as response:
        assert response.headers["Cache-Control"] == "no-store"
        result = json.load(response)
    assert all(set(row) == {"connection_id", "client_id", "connection_name", "client_name",
                            "uplink_observed", "downlink_observed", "sampled_at"} for row in result)
    return {(r["connection_id"], r["client_id"]): r for r in result}

end = time.monotonic() + 12
while True:
    saved = observed()
    if all(key in saved and saved[key]["uplink_observed"] == rows[key]["uplink_bytes"]
           and saved[key]["downlink_observed"] == rows[key]["downlink_bytes"] for key in expected):
        break
    assert time.monotonic() < end, "background sample did not persist actual traffic"
    time.sleep(0.25)
assert all(key in expected or (key[1] == fixture["unobserved"] and
    not row["uplink_observed"] and not row["downlink_observed"]) for key, row in saved.items())
again = observed()
assert all(again[key]["uplink_observed"] == saved[key]["uplink_observed"]
    and again[key]["downlink_observed"] == saved[key]["downlink_observed"] for key in expected)
print("Installed Debian observed Xray usage: authenticated background samples persisted exact observed bytes without double counting")
# Pass only the fixture session and the observed lower bounds within the guest
# for a second observation after automatic expiry recovery.
fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
with os.fdopen(fd, "w") as stream:
    json.dump({"cookie": fixture["cookie"], "generation": fixture["generation"], "rows": [saved[key] for key in expected]}, stream)
