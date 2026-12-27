#!/usr/bin/env bash
# Called only by the authenticated root update coordinator. Isolated managed workers.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
die(){ printf 'Core update: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && $# == 5 ]] || die 'root and exact arguments required'
kind=$1 archive=$2 digest=$3 version=$4 original=$5
case "$kind" in
 xray) core=xray; option=; unit_hash=b271cd520cbd970f4dad69792aa0acf186e8ced7681f52c37ac92d56d6853f77;;
 sudoku) core=sudoku; option=--allow-sudoku-wildcard; unit_hash=91e2d9a7031c02aa05b939112dbab529f0237a6ad844e39ccecb35781def6caa;;
 mtproto) core=telemt; option=; unit_hash=58f605ebed603c3a623200d86c5e950547fbcde5e0bdfffdb7f8e93f411577ad;;
 *) die 'unknown core';;
esac
[[ $digest =~ ^[0-9a-f]{64}$ && $original =~ ^[0-9a-f]{64}$ && $version =~ ^v?[0-9][A-Za-z0-9.+-]{1,79}$ ]] || die 'bad metadata'
app=/usr/lib/connect-hub-re config=/etc/connect-hub-re state=/var/lib/connect-hub-re-updates
name=connect-hub-re unit=connect-hub-re-$kind.service binary=$app/$core marker=$config/primary-maintenance
[[ $archive == "$state/"* && -f $archive && ! -L $archive && $(stat -c %u "$archive") == 0 ]] || die 'invalid private archive'
hash(){ sha256sum -- "$1" | cut -d' ' -f1; }
trusted(){ [[ -f $1 && ! -L $1 && $(stat -c '%u:%g:%a' "$1") == "0:0:$2" ]]; }
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die 'installation lock busy'
[[ $(hash "$archive") == "$digest" ]] || die 'archive changed'
for p in "$app" "$config"; do [[ -d $p && ! -L $p && $(stat -c '%u:%g:%a' "$p") == 0:0:755 ]] || die 'unexpected directory'; done
[[ ! -e $marker && ! -L $marker ]] || die 'maintenance already active'
trusted "$binary" 755 && [[ $(hash "$binary") == "$original" ]] || die 'binary changed'
local_xray=0
# A managed HTTPS Xray runs in the panel process, not in a dedicated worker.
# Accept only the fixed root-owned binary and the authenticated local control.
if [[ $kind == xray && ! -e $config/primary-xray && ! -L $config/primary-xray ]] &&
   trusted "$config/environment" 600 &&
   [[ $(grep -cFx 'CONNECT_HUB_XRAY_BINARY=/usr/lib/connect-hub-re/xray' "$config/environment") == 1 ]] &&
   ! grep -q '^CONNECT_HUB_XRAY_WORKER=' "$config/environment"; then
 local_xray=1
else
 trusted "$config/primary-$kind" 600 && cmp -s "$config/primary-$kind" <(printf 'ENGINE_BINARY=%s\nENGINE_ARGS=%s\n' "$binary" "$option") || die 'worker is not managed'
 unitfile=/usr/lib/systemd/system/$unit
 trusted "$unitfile" 644 && [[ $(hash "$unitfile") == "$unit_hash" &&
   $(readlink -f "$(systemctl show -p FragmentPath --value "$unit")") == "$(readlink -f "$unitfile")" &&
   -z $(systemctl show -p DropInPaths --value "$unit") && $(systemctl is-enabled "$unit") == enabled ]] || die 'unexpected worker unit'
 systemctl is-active --quiet "$unit" || die 'worker must be running'
fi
systemctl is-active --quiet "$name.service" || die 'panel must be running'
args=(); [[ -z $option ]] || args+=("$option")
status(){
 if ((local_xray)); then "$app/connect-hub" published-core-control status
 else runuser -u "$name" -- env -i PATH=/usr/bin:/bin "$app/connect-hub" check-primary-worker "$kind" --binary "$binary" "${args[@]}" --status-json
 fi
}
before=$(status) || die 'worker is not healthy'
[[ $before =~ ^\[\"(running|stopped)\",[0-9]+\]$ ]] || die 'unknown runtime state'
restored(){ for ((i=0;i<30;i++)); do if [[ $(status 2>/dev/null) == "$before" ]]; then return 0; fi; sleep 1; done; return 1; }
stage=$(mktemp -d "$app/.core-update-$kind.XXXXXXXX")
published=0 frozen=0 panel_stopped=0 worker_stopped=0 success=0 rollback=0
journal=/var/lib/$name-$kind/intent.json
private=$(mktemp -d "$state/.core-recovery-$kind.XXXXXXXX")
had_intent=0
reset_intent(){
 if ((had_intent)) && [[ $before == *running* ]]; then
   runuser -u "$name-$kind" -- /usr/bin/python3 - "$journal" <<'PYINTENT'
import json,os,sys,tempfile
p=sys.argv[1]
with open(p) as f: value=json.load(f)
assert value["version"]==1 and 0<=value["attempts"]<=3
value["attempts"]=0
fd,tmp=tempfile.mkstemp(prefix=".maintenance.",dir=os.path.dirname(p))
try:
    with os.fdopen(fd,"w") as f: json.dump(value,f,separators=(",",":")); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,p)
    d=os.open(os.path.dirname(p),os.O_DIRECTORY); os.fsync(d); os.close(d)
finally:
    if os.path.exists(tmp): os.unlink(tmp)
PYINTENT
 fi
}
cleanup(){
 local rc=$?; trap - EXIT; set +e
 if (( !success )); then
   if (( published )); then
     if ((!local_xray)); then systemctl stop "$unit" || rollback=1; fi
     if (( !rollback )); then
       mv -fT "$stage/original" "$binary" || rollback=1
       if (( had_intent )); then
         runuser -u "$name-$kind" -- /usr/bin/bash -c 'set -e; umask 077; tmp=$(mktemp "${1%/*}/.restore.XXXXXXXX"); cat > "$tmp"; mv -fT "$tmp" "$1"' _ "$journal" < "$private/intent" || rollback=1
       fi
       for f in geoip.dat geosite.dat core-xray.assets; do
         if [[ -f $stage/old-$f ]]; then mv -fT "$stage/old-$f" "$app/$f" || rollback=1
         elif [[ -f $stage/new-$f && ! -e $stage/publish-$f ]]; then rm -f "$app/$f" || rollback=1; fi
       done
     fi
   fi
   if (( worker_stopped && !rollback )); then reset_intent && systemctl start "$unit" && restored || rollback=1; fi
   if (( local_xray && published && !rollback )); then
      if [[ $before == *running* ]]; then "$app/connect-hub" published-core-control restart >/dev/null || rollback=1; fi
      restored || rollback=1
   fi
 fi
 if (( frozen && !rollback )); then rm -f "$marker" || rollback=1; fi
 if (( panel_stopped && !rollback )); then systemctl start "$name.service" || rollback=1; fi
 if (( rollback )); then echo "Recovery required: $stage and $private" >&2; exit 1; fi
 rm -rf "$stage" "$private"
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Extract only exact regular members, bound expanded bytes, never extract paths.
timeout 60 /usr/bin/python3 - "$archive" "$stage" "$core" <<'PY'
import os,sys,tarfile,zipfile,stat
source,dest,core=sys.argv[1:]
def copy(stream, size, name):
    assert 0 < size <= 100*1024*1024
    with open(os.path.join(dest,"next-"+name),"xb") as out:
        remaining=size
        while remaining:
            block=stream.read(min(65536,remaining))
            assert block
            out.write(block); remaining-=len(block)
        assert not stream.read(1)
if core=="xray":
    with zipfile.ZipFile(source) as a:
        for name in (core,"geoip.dat","geosite.dat"):
            candidates=[e for e in a.infolist() if e.filename==name]
            assert len(candidates)==1
            e=candidates[0]; assert not e.is_dir() and not stat.S_ISLNK(e.external_attr>>16)
            with a.open(e) as stream: copy(stream,e.file_size,name)
else:
    with tarfile.open(source,"r:gz") as a:
        candidates=[e for e in a if e.name.rstrip("/").split("/")[-1]==core and e.isfile()]
        assert len(candidates)==1
        e=candidates[0]
        with a.extractfile(e) as stream: copy(stream,e.size,core)
with open(os.path.join(dest,"next-"+core),"rb") as f: header=f.read(20)
assert header[:6]==b"\x7fELF\x02\x01"
import platform
assert int.from_bytes(header[18:20],"little")=={"x86_64":62,"aarch64":183}[platform.machine()]
PY
install -m 755 -o root -g root "$stage/next-$core" "$stage/new"
cp -p "$binary" "$stage/original"
if [[ $kind == xray ]]; then
 for f in geoip.dat geosite.dat; do
   # Preserve any existing GeoData exactly; core and GeoData updates are independently managed.
   if [[ -e $app/$f || -L $app/$f ]]; then
      trusted "$app/$f" 644 || die 'untrusted GeoData'
      # The current configuration may depend on exact user-selected categories.
      # Never substitute existing routing data as a side effect of a core update.
      install -m 644 "$app/$f" "$stage/$f"
      continue
   fi
   install -m 644 -o root -g root "$stage/next-$f" "$stage/publish-$f"
   touch "$stage/new-$f"
   install -m 644 "$stage/publish-$f" "$stage/$f"
 done
 # The sidecar is generated only by the root updater after archive verification.
 # For existing files retain only the old approved digest, not a custom digest.
 geoip=custom; geosite=custom; ip_source="- -"; site_source="- -"
 for f in geoip.dat geosite.dat; do
   actual=$(hash "$stage/$f")
   source="- -"
   if [[ -f $stage/new-$f ]]; then approved=$actual; source="$version $digest"
   else
     case $f in geoip.dat) pin=283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4;; geosite.dat) pin=daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7;; esac
     approved=custom
     if [[ $actual == "$pin" ]]; then approved=$actual
     elif trusted "$app/core-xray.assets" 644; then
       read -r old_version old_binary old_geoip old_geosite old_ip_tag old_ip_archive old_site_tag old_site_archive < "$app/core-xray.assets"
       if [[ $old_binary == "$original" ]]; then
         expected=$old_geoip; [[ $f != geosite.dat ]] || expected=$old_geosite
         if [[ $actual == "$expected" ]]; then
           approved=$actual
           if [[ $f == geoip.dat ]]; then source="${old_ip_tag:--} ${old_ip_archive:--}"; else source="${old_site_tag:--} ${old_site_archive:--}"; fi
         fi
       fi
     fi
   fi
   if [[ $f == geoip.dat ]]; then geoip=$approved; ip_source=$source; else geosite=$approved; site_source=$source; fi
 done
 printf '%s %s %s %s %s %s\n' "$version" "$(hash "$stage/new")" "$geoip" "$geosite" "$ip_source" "$site_source" > "$stage/core-xray.assets"
 chown root:root "$stage/core-xray.assets"; chmod 644 "$stage/core-xray.assets"
 if [[ -e $app/core-xray.assets || -L $app/core-xray.assets ]]; then
   trusted "$app/core-xray.assets" 644 || die 'untrusted GeoData manifest'
   cp -p "$app/core-xray.assets" "$stage/old-core-xray.assets"
 fi
 cp -p "$stage/core-xray.assets" "$stage/publish-core-xray.assets"
 touch "$stage/new-core-xray.assets"
fi
(set -o noclobber; : > "$marker") || die 'maintenance marker conflict'
frozen=1; sync -f "$config"
chmod 0711 "$stage"
# Verify the candidate executable while the existing generation still serves traffic.
if [[ $kind == xray ]]; then version_arg=version; else version_arg=--version; fi
probe_account=$name-$kind
if ((local_xray)); then probe_account=$name; fi
reported=$(timeout 10 runuser -u "$probe_account" -- env -i PATH=/usr/bin:/bin "$stage/new" "$version_arg" 2>&1) || die 'candidate version probe failed'
grep -Fq -- "${version#v}" <<<"$reported" || die 'candidate version does not match release'
if ((local_xray)); then
 if [[ $before == *running* ]]; then
   "$app/connect-hub" published-core-control validate --candidate "$stage/new" >/dev/null || die 'candidate rejected current configuration'
 else
   # Validate configured inactive connections too; the control accepts an empty configuration.
   "$app/connect-hub" published-core-control validate --candidate "$stage/new" >/dev/null || die 'candidate rejected current configuration'
 fi
else
 timeout 45 runuser -u "$name-$kind" -- env -i PATH=/usr/bin:/bin "$app/connect-hub" check-primary-worker "$kind" --binary "$binary" "${args[@]}" --candidate "$stage/new" || die 'candidate rejected current configuration'
 panel_stopped=1; systemctl stop "$name.service"
fi
[[ $(status) == "$before" && $(hash "$binary") == "$original" ]] || die 'runtime changed during maintenance'
if ((!local_xray)); then
 worker_stopped=1; systemctl stop "$unit"
 if [[ -f $journal && ! -L $journal ]]; then
  runuser -u "$name-$kind" -- /usr/bin/cat "$journal" > "$private/intent"
  had_intent=1
 elif [[ $before == *running* ]]; then
  die 'running generation has no recoverable intent'
 fi
fi
published=1; mv -fT "$stage/new" "$binary"
if [[ $kind == xray ]]; then
 for f in geoip.dat geosite.dat core-xray.assets; do [[ -f $stage/publish-$f ]] || continue; mv -fT "$stage/publish-$f" "$app/$f"; done
fi
sync -f "$app"
if ((local_xray)); then
 if [[ $before == *running* ]]; then "$app/connect-hub" published-core-control restart >/dev/null || die 'new Xray restart failed'; fi
else
 reset_intent
 systemctl start "$unit"
fi
restored || die 'new core did not recover its prior running state'
# Execute the upgraded core only as its isolated service account, never root.
if [[ $kind == xray ]]; then version_arg=version; else version_arg=--version; fi
reported=$(timeout 10 runuser -u "$probe_account" -- env -i PATH=/usr/bin:/bin "$binary" "$version_arg" 2>&1) || die 'core version probe failed'
grep -Fq -- "${version#v}" <<<"$reported" || die 'core version does not match release'
record=$(mktemp "$state/.core-version.XXXXXXXX")
if [[ $kind == xray ]]; then
 cat "$app/core-xray.assets" > "$record"
else
 printf '%s %s\n' "$version" "$(hash "$binary")" > "$record"
fi
chmod 600 "$record"; sync -f "$record"
mv -fT "$record" "$state/core-$kind.version"
sync -f "$state"
success=1
