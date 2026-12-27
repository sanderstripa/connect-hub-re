current=$(installed)
[[ $current == installed\ * ]] || die "$(msg 'RE не установлен' 'RE is not installed')"
current=${current#installed }
if [[ $current == "$version" ]]; then printf '%s\n' "$(msg 'Уже установлена выбранная версия.' 'Selected version is already installed.')"; exit 0; fi
dpkg --compare-versions "$current" lt "$version" || die "$(msg 'понижение версии запрещено' 'downgrade refused')"
[[ -f /usr/lib/connect-hub-re/update.sh && ! -L /usr/lib/connect-hub-re/update.sh && $(stat -c '%u:%a' /usr/lib/connect-hub-re/update.sh) == 0:755 ]] || die 'verified installed updater required'
prepare
bash /usr/lib/connect-hub-re/update.sh --package "$pkg" --sha256 "$package_sha"
[[ $(installed) == "installed $version" ]] || die 'update did not install the requested version'
