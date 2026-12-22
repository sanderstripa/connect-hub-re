"""Verify both actual engine counters and independent stop via trusted HTTPS."""
import json
import os
from pathlib import Path
import ssl
import sys
import time
import urllib.error
import urllib.request

assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI")=="1"
assert os.geteuid()==0
phase=sys.argv[1]
assert phase in {"stop-hy2","finish"}
session=Path("/var/tmp/re-ci-coexist-session")
assert session.stat().st_mode&0o777==0o600
saved=json.loads(session.read_text())
origin="https://panel.fixture.invalid:18443"
context=ssl.create_default_context(cafile="/fixture/ca.crt")
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
def api(path,body=None):
    req=urllib.request.Request(origin+"/api/v1"+path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Origin":origin,"Content-Type":"application/json","Cookie":saved["cookie"]})
    with opener.open(req,timeout=65) as resp:return json.load(resp)

if phase=="stop-hy2":
    assert api("/runtime/hy2")["phase"]=="running"
    assert api("/runtime/xray")["phase"]=="running"
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        try:
            x=api("/runtime/xray/usage")["clients"]
            h=api("/runtime/hy2/users")
        except urllib.error.HTTPError as error:
            assert error.code==409
            time.sleep(.2)
            continue
        assert len(x)==len(h)==1
        assert x[0]["connection_id"]==saved["xray"]["connection_id"] and x[0]["client_id"]==saved["xray"]["client_id"]
        assert h[0]["connection_id"]==saved["hy2"]["connection_id"] and h[0]["client_id"]==saved["hy2"]["client_id"]
        if x[0]["uplink_bytes"] and x[0]["downlink_bytes"] and h[0]["upload_bytes"] and h[0]["download_bytes"]:break
        time.sleep(.2)
    else:raise RuntimeError("distinct real per-engine bytes were not observed")
    print("Trusted Debian coexistence: independent actual client bytes, no cross-engine identity in counters")
    assert api("/runtime/hy2","stop")["phase"]=="stopped"
    assert api("/runtime/xray")["phase"]=="running"
else:
    assert api("/runtime/hy2")["phase"]=="stopped"
    assert api("/runtime/xray")["phase"]=="running"
    assert api("/runtime/xray","stop")["phase"]=="stopped"
    session.unlink()
    print("Trusted Debian coexistence: stopping the worker left Xray available for a further independent client")
