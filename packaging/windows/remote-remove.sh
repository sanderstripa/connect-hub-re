[[ $(installed) == installed\ * ]] || die "$(msg 'RE не установлен' 'RE is not installed')"
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die "$(msg 'установка или обновление уже запущены' 'installation or update in progress')"
units=(connect-hub-re-backup.timer connect-hub-re-security.timer connect-hub-re-updates.service connect-hub-re-heartbeat.service connect-hub-re-https.service connect-hub-re.service connect-hub-re-xray.service connect-hub-re-sudoku.service connect-hub-re-mtproto.service connect-hub-re-hy2.service connect-hub-re-tuic.service connect-hub-re-guard.service connect-hub-re-backup.service connect-hub-re-security.service)
# Reject unexpected unit overrides before changing any service.
for unit in "${units[@]}"; do
    path=$(systemctl show -p FragmentPath --value "$unit")
    [[ -z $path || $path == "/usr/lib/systemd/system/$unit" || $path == "/etc/systemd/system/$unit" || $path == "/lib/systemd/system/$unit" ]] || die "unexpected service path: $unit"
done
for unit in "${units[@]}"; do
    [[ $(systemctl show -p LoadState --value "$unit") == not-found ]] && continue
    systemctl stop "$unit"
    if systemctl is-enabled --quiet "$unit"; then systemctl disable "$unit"; fi
done
dpkg --remove connect-hub-re
systemctl daemon-reload
[[ $(installed) != installed\ * ]] || die 'package removal failed'
printf '%s\n' "$(msg 'Пакет удалён. Данные, настройки и резервные копии сохранены.' 'Package removed. Data, settings and backups retained.')"
