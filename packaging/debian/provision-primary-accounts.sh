#!/usr/bin/env bash
# Provision inert service identities only. No configuration, network or service changes.
set -Eeuo pipefail
umask 077
export LC_ALL=C
die() { printf 'Primary worker identity: %s\n' "$*" >&2; exit 1; }
((EUID == 0)) || die 'root required'
[[ $# == 0 ]] || die 'no arguments accepted'
exec 8>/run/lock/connect-hub-re-primary-accounts.lock
flock -n 8 || die 'another account provisioning operation is running'
panel=connect-hub-re
getent passwd "$panel" >/dev/null && getent group "$panel" >/dev/null || die 'panel account must exist'
panel_uid=$(id -u "$panel")
panel_gid=$(id -g "$panel")
[[ $panel_uid != 0 && $panel_gid != 0 ]] || die 'panel must be unprivileged'
uid_min=$(awk '$1=="UID_MIN" {n=$2} END {print n?n:1000}' /etc/login.defs)
gid_min=$(awk '$1=="GID_MIN" {n=$2} END {print n?n:1000}' /etc/login.defs)
[[ $uid_min =~ ^[1-9][0-9]*$ && $gid_min =~ ^[1-9][0-9]*$ ]] || die 'invalid system identity ranges'
kinds=(xray sudoku mtproto)
validate() {
    local account=$1 home="/var/lib/$1" pw gr uid gid shadow groups n h shell group_name group_id members lock
    pw=$(getent passwd "$account") || return 1
    gr=$(getent group "$account") || return 1
    # Refuse non-local and aliased identities. Do not repair or adopt an
    # existing mismatched account, or reuse its UID/GID for a new worker.
    grep -Fxq -- "$pw" /etc/passwd && grep -Fxq -- "$gr" /etc/group || return 1
    IFS=: read -r n _ uid gid _ h shell <<<"$pw"
    [[ $n == "$account" && $h == "$home" && $shell == /usr/sbin/nologin &&
        $uid =~ ^[1-9][0-9]*$ && $gid =~ ^[1-9][0-9]*$ ]] || return 1
    ((uid < uid_min && gid < gid_min && uid != panel_uid && gid != panel_gid)) || return 1
    [[ $(getent passwd "$uid") == "$pw" && $(getent group "$gid") == "$gr" ]] || return 1
    IFS=: read -r group_name _ group_id members <<<"$gr"
    [[ $group_name == "$account" && $group_id == "$gid" && -z $members ]] || return 1
    # Private primary group, no duplicate local account or supplementary groups.
    [[ $(awk -F: -v u="$uid" -v g="$gid" '$3==u || $4==g {n++} END {print n+0}' /etc/passwd) == 1 ]] || return 1
    [[ $(awk -F: -v g="$gid" '$3==g {n++} END {print n+0}' /etc/group) == 1 ]] || return 1
    groups=$(id -G "$account") || return 1
    [[ $groups == "$gid" ]] || return 1
    shadow=$(getent shadow "$account") || return 1
    IFS=: read -r _ lock _ <<<"$shadow"
    [[ $lock == '!'* || $lock == '*'* ]] || return 1
    # systemd creates this directory on service start. Never chown or follow
    # any path that might belong to somebody else.
    [[ ! -L $home ]] || return 1
    if [[ -e $home ]]; then
        [[ -d $home && $(stat -c '%u:%g:%a' "$home") == "$uid:$gid:700" ]] || return 1
    fi
}
# Inspect every name first so a conflict in the last one cannot create the
# first two as a side effect. A valid existing identity is left unchanged.
for kind in "${kinds[@]}"; do
    account=$panel-$kind
    if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then
        validate "$account" || die "refusing existing or inconsistent account $account"
    else
        [[ ! -e /var/lib/$account && ! -L /var/lib/$account ]] || die "unowned state path for $account"
    fi
done
for kind in "${kinds[@]}"; do
    account=$panel-$kind
    if ! getent passwd "$account" >/dev/null; then
        useradd --system --user-group --home-dir "/var/lib/$account" --no-create-home --shell /usr/sbin/nologin "$account"
    fi
    validate "$account" || die "account validation failed: $account"
done
printf 'Dedicated Xray, Sudoku, and MTProto service identities verified; no services enabled.\n'
