"""Exercise read-only APT resolution and separately authorized local maintenance.
All package content and source metadata belong to this disposable CI guest.
No real packages, network repository downloads or production trust changes.
"""
import hashlib
import gzip
from email.utils import formatdate
import json
import os
import pty
import select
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
    repo=root/"repo"
    (repo/"pool").mkdir(parents=True,mode=0o755)
    def build(name,version,dep,destination):
        base=root/f"{name}-{version}"
        (base/"DEBIAN").mkdir(parents=True)
        (base/"DEBIAN/control").write_text(schema.format(name=name,version=version)+dep)
        subprocess.run(["dpkg-deb","--root-owner-group","--build",base,destination],check=True)
        destination.chmod(0o644)
    for name in ("chre-fixture-simple","chre-fixture-security","chre-fixture-security-direct","chre-fixture-security-manual"):
        deb=root/(name+".deb")
        build(name,"1.0","",deb)
        subprocess.run(["dpkg","-i",deb],check=True)
    subprocess.run(["apt-mark","auto","chre-fixture-security-direct"],check=True,stdout=subprocess.DEVNULL)
    records = {
        "fixture": [("chre-fixture-simple","2.0",""),("chre-fixture-dep","1.0","")],
        "fixture-security": [("chre-fixture-security","2.0","Depends: chre-fixture-dep\n"),
                             ("chre-fixture-security-direct","2.0",""),
                             ("chre-fixture-security-manual","2.0","")],
    }
    def write_repo(records):
        for suite,pkgs in records.items():
            dist=root/"repo/dists"/suite
            idx=dist/"main/binary-amd64/Packages"
            idx.parent.mkdir(parents=True,exist_ok=True)
            metadata=[]
            for name,version,dep in pkgs:
                relative=f"pool/{name}_{version}.deb"
                package=repo/relative
                build(name,version,dep,package)
                metadata.append(schema.format(name=name,version=version)+dep+
                    f"Filename: {relative}\nSize: {package.stat().st_size}\nSHA256: {hashlib.sha256(package.read_bytes()).hexdigest()}\n")
            idx.write_text("\n".join(metadata))
            zipped=idx.with_suffix(".gz")
            zipped.write_bytes(gzip.compress(idx.read_bytes(),mtime=0))
            release=f"Origin: CI Fixture\nLabel: CI Fixture\nSuite: {suite}\nCodename: {suite}\nArchitectures: amd64\nComponents: main\nDate: {formatdate(usegmt=True)}\nSHA256:\n"
            for path in (idx,zipped):
                release+=f" {hashlib.sha256(path.read_bytes()).hexdigest()} {path.stat().st_size} {path.relative_to(dist)}\n"
            (dist/"Release").write_text(release)
    write_repo(records)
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
    assert len(plan["upgrades"]) == 4 and len(plan["new_dependencies"]) == 1
    rows={row["package"]:row for row in plan["upgrades"]}
    assert rows["chre-fixture-simple"] == {"package":"chre-fixture-simple","architecture":"amd64",
        "installed":"1.0","candidate":"2.0","security":False,"plan":"direct"}
    assert rows["chre-fixture-security"] == {"package":"chre-fixture-security","architecture":"amd64",
        "installed":"1.0","candidate":"2.0","security":True,"plan":"expanded"}
    assert rows["chre-fixture-security-direct"] == {"package":"chre-fixture-security-direct","architecture":"amd64",
        "installed":"1.0","candidate":"2.0","security":True,"plan":"direct"}
    assert rows["chre-fixture-security-manual"] == {"package":"chre-fixture-security-manual","architecture":"amd64",
        "installed":"1.0","candidate":"2.0","security":True,"plan":"direct"}
    assert plan["new_dependencies"] == [{"package":"chre-fixture-dep","architecture":"amd64","version":"1.0"}]
    assert before == digest(), "read-only APT simulation changed installed package state"
    assert subprocess.check_output(["dpkg-query","-W","-f=${Version}","chre-fixture-security"],text=True) == "1.0"
    print("Installed Debian APT plan: local security candidate, additional dependency, empty cache and read-only state verified")

    # Actual installs are a separate local root terminal action, never an
    # HTTP privilege escalation. Temporarily isolate this disposable guest's
    # repository list so the real refresh cannot contact a network.
    binary="/usr/lib/connect-hub-re/connect-hub"
    disabled=root/"disabled-sources"
    disabled.mkdir(mode=0o700)
    original_sources=Path("/etc/apt/sources.list")
    source_dir=Path("/etc/apt/sources.list.d")
    originals=[p for p in (original_sources,*source_dir.glob("*.list"),*source_dir.glob("*.sources"))
               if p!=source and (p.exists() or p.is_symlink())]
    moved=[]
    def version(name):
        result=subprocess.run(["dpkg-query","-W","-f=${db:Status-Status} ${Version}",name],
                              text=True,capture_output=True)
        return result.stdout.strip() if result.returncode==0 else None
    def terminal(action,answer,success=True):
        pid,fd=pty.fork()
        if pid==0:
            os.execv(binary,[binary,"os-maintenance",action])
        output=b""
        answered=False
        native_answered=False
        status=None
        end=time.monotonic()+70
        try:
            while time.monotonic()<end:
                result=os.waitpid(pid,os.WNOHANG)
                if result[0]:
                    status=os.waitstatus_to_exitcode(result[1]);break
                if select.select([fd],[],[],.15)[0]:
                    try: output+=os.read(fd,8192)
                    except OSError: time.sleep(.1)
                if not answered and b"to authorize this local OS operation" in output:
                    os.write(fd,answer.encode()+b"\n");answered=True
                if answered and not native_answered and (b"[Y/n]" in output or b"[y/N]" in output):
                    assert answer=="APPLY"
                    os.write(fd,b"y\n");native_answered=True
            assert status is not None, "local fixture maintenance command timed out"
            assert answered and (status==0)==success, output[-5000:].decode(errors="replace")
        finally:
            os.close(fd)
        return output.decode(errors="replace")
    try:
        for i,path in enumerate(originals):
            saved=disabled/f"source-{i}"
            path.rename(saved);moved.append((saved,path))
        before=digest()
        refused=subprocess.run([binary,"os-maintenance","upgrade-direct"],input=b"APPLY\n",capture_output=True)
        assert refused.returncode!=0 and digest()==before
        refused=subprocess.run(["runuser","-u","connect-hub-re","--",binary,"os-maintenance","refresh"],capture_output=True)
        assert refused.returncode!=0 and digest()==before
        terminal("upgrade-direct","NO",success=False)
        assert digest()==before
        terminal("refresh","REFRESH")
        assert digest()==before
        terminal("security-direct","APPLY")
        assert version("chre-fixture-security-direct")=="installed 2.0"
        assert "chre-fixture-security-direct" in subprocess.check_output(["apt-mark","showauto"],text=True).splitlines()
        assert version("chre-fixture-security-manual")=="installed 2.0"
        assert "chre-fixture-security-manual" in subprocess.check_output(["apt-mark","showmanual"],text=True).splitlines()
        assert version("chre-fixture-simple")=="installed 1.0"
        assert version("chre-fixture-security")=="installed 1.0"
        assert version("chre-fixture-dep") is None
        terminal("upgrade-direct","APPLY")
        assert version("chre-fixture-simple")=="installed 2.0"
        assert "chre-fixture-simple" in subprocess.check_output(["apt-mark","showmanual"],text=True).splitlines()
        assert version("chre-fixture-security")=="installed 1.0"
        assert version("chre-fixture-dep") is None
        terminal("upgrade-with-dependencies","APPLY")
        assert version("chre-fixture-security")=="installed 2.0"
        assert version("chre-fixture-dep")=="installed 1.0"
        final=json.load(opener.open(endpoint,timeout=50))
        assert final["state"]=="local_cache" and final["upgrades"]==[] and final["new_dependencies"]==[]
        print("Installed Debian local APT maintenance: root/TTY refusal, cancellation, index refresh, security-only direct upgrade, direct upgrade and explicit dependency upgrade verified")
        # Re-publish new *fixture-only* versions to test the installed
        # web update coordinator without any public network repositories.
        web_records={
            "fixture":[("chre-fixture-simple","3.0",""),("chre-fixture-dep2","1.0","")],
            "fixture-security":[("chre-fixture-security","3.0","Depends: chre-fixture-dep2\n"),
                ("chre-fixture-security-direct","3.0",""),("chre-fixture-security-manual","3.0","")],
        }
        write_repo(web_records)
        web_endpoint=origin+"/api/v1/maintenance/update-center"
        def web_state():
            return json.load(opener.open(web_endpoint,timeout=10))
        def web_send(payload,expected=202,header=origin,session=opener):
            req=urllib.request.Request(web_endpoint,data=json.dumps(payload).encode(),
                headers={"Origin":header,"Content-Type":"application/json"})
            try:
                with session.open(req,timeout=10) as response:
                    assert response.status==expected,response.status
            except urllib.error.HTTPError as error:
                assert error.code==expected,(error.code,error.read())
        def web_wait(action):
            for _ in range(240):
                value=web_state()
                job=value.get("operation")
                if job and job["action"]==action and job["state"]!="running":return value
                time.sleep(.5)
            raise AssertionError(f"web fixture action timed out: {action}")
        for _ in range(30):
            if web_state()["control_available"]:break
            time.sleep(.25)
        else:raise AssertionError("installed web updater unavailable")
        web_send({"action":"check"},expected=401,session=guest_only)
        web_send({"action":"check"},expected=403,header="https://other.invalid")
        web_send({"action":"check"})
        checked=web_wait("check")
        assert checked["apt_refreshed"] and len(checked["apt"]["upgrades"])==4,checked
        # The isolated guest cannot discover a public stable release, but
        # successful local APT refresh must remain independently actionable.
        assert checked["release"]["state"]=="unknown" and checked["operation"]["state"]=="partial",checked
        assert version("chre-fixture-security-direct")=="installed 2.0"
        web_send({"action":"security","generation":"stale-plan"},expected=409)
        web_send({"action":"security","generation":checked["generation"]})
        changed=web_wait("security")
        assert changed["operation"]["state"]=="succeeded",changed
        assert version("chre-fixture-security-direct")=="installed 3.0"
        assert version("chre-fixture-security-manual")=="installed 3.0"
        assert version("chre-fixture-simple")=="installed 2.0"
        assert version("chre-fixture-security")=="installed 2.0"
        assert version("chre-fixture-dep2") is None
        assert "chre-fixture-security-direct" in subprocess.check_output(["apt-mark","showauto"],text=True).splitlines()
        assert "chre-fixture-security-manual" in subprocess.check_output(["apt-mark","showmanual"],text=True).splitlines()
        web_send({"action":"all","generation":checked["generation"]},expected=409)
        web_send({"action":"check"})
        approved=web_wait("check")
        assert approved["apt_refreshed"] and len(approved["apt"]["upgrades"])==2,approved
        web_send({"action":"all","generation":approved["generation"]})
        installed=web_wait("all")
        assert installed["operation"]["state"]=="succeeded",installed
        assert version("chre-fixture-simple")=="installed 3.0"
        assert version("chre-fixture-security")=="installed 3.0"
        assert version("chre-fixture-dep2")=="installed 1.0"
        assert installed["apt"]["upgrades"]==[] and installed["apt"]["new_dependencies"]==[]
        print("Installed Debian web update center: independently refreshed APT plan, stale plan refused, real security-only and all eligible updates including dependency, verified installed versions and retained auto/manual flags")

    finally:
        for saved,path in reversed(moved):
            saved.rename(path)
