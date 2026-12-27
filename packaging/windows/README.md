# Windows installer 1.1.5

Download the native x64 `Connect-Hub-RE-Installer.exe` from the official
[1.1.5 release](https://github.com/sanderstripa/connect-hub-re/releases/tag/v1.1.5).
Verify its SHA-256 against the release's SHA256SUMS. Run it in an interactive
Windows terminal with the system OpenSSH Client enabled.

Select Russian or English and Install, Update or Remove. Enter the Linux
server's IP/DNS, SSH port and account (root or a sudo-enabled administrator).
Choose an explicit private SSH key file or leave the field empty to use
OpenSSH's normal identities and password prompts. Verify the SSH host key
fingerprint with the server provider before accepting it. No SSH password,
key contents or passphrase is captured by the launcher.

Supported target servers: Debian 13 and Ubuntu 22.04/24.04/26.04 LTS,
amd64 and arm64. Installation uses the same pinned native Linux package
and wizard as the one-command Linux installer. Update uses the existing
transactional updater and refuses downgrades; selecting the installed version
is a no-op. Remove stops only the RE services and removes the RE package,
retaining configuration, databases, recovery archives, separately installed
components and OS settings. A clean reinstall deliberately refuses preserved
data; do not delete data unless you have an independently verified backup.
The Windows launcher is a console utility, not a local Windows VPN client.

The release workflow verifies the exact executable on Windows with SSH into
disposable Debian WSL2 guests, covering fresh installation, existing
installation upgrade, login, retained node and TLS identity, repeat-update
and removal retaining data. The shipped executable uses immutable source,
package and guide hashes. Tests use an isolated TLS fixture serving the exact
candidate bytes before publication. No public certificate or production
server is assumed.
