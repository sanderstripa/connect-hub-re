[[ $(installed) != installed\ * ]] || die "$(msg 'RE уже установлен; выбери обновление' 'RE already installed; select update')"
[[ ! -e /var/lib/connect-hub-re && ! -L /var/lib/connect-hub-re && ! -e /etc/connect-hub-re && ! -L /etc/connect-hub-re && ! -e /var/lib/connect-hub-re-recovery && ! -L /var/lib/connect-hub-re-recovery ]] || die "$(msg 'найдены данные предыдущей установки; ничего не перезаписываю' 'previous installation data found; refusing overwrite')"
prepare
download "https://raw.githubusercontent.com/sanderstripa/connect-hub-re/$source_rev/packaging/debian/install.sh" "$stage/guided.sh" "$guide_sha"
bash "$stage/guided.sh" --guided --package "$pkg" --sha256 "$package_sha" </dev/tty
