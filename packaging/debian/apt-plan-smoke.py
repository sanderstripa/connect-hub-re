"""Exercise real read-only APT resolution on a disposable installed Debian.
The local repository and all three fake package names belong to this CI guest.
No downloaded packages, host package upgrades or production trust changes.
"""
import hashlib
import gzip
from email.utils import formatdate
import json
import os
from pathlib import Path
import subprocess
import time
import urllib.error
import urllib.request

def apt_plan_fixture(opener, origin):
    assert os.getenv("CONNECT_HUB_RE_DISPOSABLE_CI") == "1"
    assert os.geteuid() == 0
    assert Path("/proc/1/comm").read_text().strip() == "systemd"
    endpoint = origin + "/api/v1/maintenance/os-plan"
    for _ in range(40):
        try:
            opener.open(origin + "/api/v1/health",timeout=1).close()
            break
        except OSError:
            time.sleep(.2)
    else:
        raise AssertionError("installed panel is not ready")
    guest_only = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        guest_only.open(endpoint,timeout=5).close()
    except urllib.error.HTTPError as error:
        assert error.code == 401
    else:
        raise AssertionError("APT plan was not private")
    pre=json.load(opener.open(endpoint,timeout=50))
    assert pre["state"] == "unknown", "empty APT cache falsely reported zero updates"
    root=Path("/var/lib/chre-apt-fixture")
    root.mkdir(mode=0o755)
    schema = """Package: {name}
Version: {version}
Architecture: amd64
Maintainer: CI Fixture <fixture@example.invalid>
Description: disposable CI metadata
"""
    for name in ("chre-fixture-simple","chre-fixture-security"):
        base=root/name
        (base/"DEBIAN").mkdir(parents=True)
        (base/"DEBIAN/control").write_text(schema.format(name=name,version="1.0"))
        deb=root/(name+".deb")
        subprocess.run(["dpkg-deb","--root-owner-group","--build",base,deb],check=True)
        subprocess.run(["dpkg","-i",deb],check=True)
    records = {
        "fixture": [("chre-fixture-simple","2.0",""),("chre-fixture-dep","1.0","")],
        "fixture-security": [("chre-fixture-security","2.0","Depends: chre-fixture-dep\n")],
    }
    for suite,pkgs in records.items():
        dist=root/"repo/dists"/suite
        idx=dist/"main/binary-amd64/Packages"
        idx.parent.mkdir(parents=True)
        idx.write_text("\n".join(schema.format(name=name,version=version)+dep+
            f"Filename: pool/{name}.deb\nSize: 1\n" for name,version,dep in pkgs))
        zipped=idx.with_suffix(".gz")
        zipped.write_bytes(gzip.compress(idx.read_bytes(),mtime=0))
        release=f"Origin: CI Fixture\nLabel: CI Fixture\nSuite: {suite}\nCodename: {suite}\nArchitectures: amd64\nComponents: main\nDate: {formatdate(usegmt=True)}\nSHA256:\n"
        for path in (idx,zipped):
            release+=f" {hashlib.sha256(path.read_bytes()).hexdigest()} {path.stat().st_size} {path.relative_to(dist)}\n"
        (dist/"Release").write_text(release)
    source=Path("/etc/apt/sources.list.d/chre-fixture.list")
    assert not source.exists()
    # The disposable local test source has no external content or network.
    source.write_text("".join(f"deb [trusted=yes] file:{root}/repo {suite} main\n" for suite in records))
    subprocess.run(["apt-get","-o",f"Dir::Etc::sourcelist={source}","-o","Dir::Etc::sourceparts=-",
        "-o","Acquire::Languages=none","update"],check=True,stdout=subprocess.DEVNULL)
    def digest():
        return hashlib.sha256(Path("/var/lib/dpkg/status").read_bytes()).hexdigest()
    before=digest()
    plan=json.load(opener.open(endpoint,timeout=50))
    assert plan["state"] == "local_cache"
    assert len(plan["upgrades"]) == 2 and len(plan["new_dependencies"]) == 1
    rows={row["package"]:row for row in plan["upgrades"]}
    assert rows["chre-fixture-simple"] == {"package":"chre-fixture-simple","architecture":"amd64",
        "installed":"1.0","candidate":"2.0","security":False,"plan":"direct"}
    assert rows["chre-fixture-security"] == {"package":"chre-fixture-security","architecture":"amd64",
        "installed":"1.0","candidate":"2.0","security":True,"plan":"expanded"}
    assert plan["new_dependencies"] == [{"package":"chre-fixture-dep","architecture":"amd64","version":"1.0"}]
    assert before == digest(), "read-only APT simulation changed installed package state"
    assert subprocess.check_output(["dpkg-query","-W","-f=${Version}","chre-fixture-security"],text=True) == "1.0"
    print("Installed Debian APT plan: local security candidate, additional dependency, empty cache and read-only state verified")
