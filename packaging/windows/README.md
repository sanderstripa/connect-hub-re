# Windows installer 1.0.0

Download `Connect-Hub-RE-Installer.exe` from the official
[Connect Hub RE 1.0.0 release](https://github.com/sanderstripa/connect-hub-re/releases/tag/v1.0.0)
and run it in an interactive Windows terminal. It installs the panel on a
Debian 13 amd64 server, not on Windows itself. Windows OpenSSH Client must
be installed; the remote account must be root or have the necessary sudo
access. Enter the server address, SSH port and account, check the host key
fingerprint against the server provider, and confirm the installation.

The native Rust launcher uses Windows OpenSSH to run the same checksum-pinned
Linux wizard. OpenSSH prompts for any SSH credentials; the launcher never
captures, stores or passes passwords as command arguments. The wizard prints
the new panel HTTPS address and generated administrator credentials.

The Windows verification workflow builds the executable, tests the exact
binary in an authenticated SSH installation into a fresh Debian 13 WSL2 guest,
checks the actual installed 1.0.0 package and pinned source, and verifies HTTPS
login using the guest fixture certificate. Only that tested executable and
its SHA-256 checksum are uploaded for the stable release. Public certificate
issuance and reachability depend on the target server's actual setup.
