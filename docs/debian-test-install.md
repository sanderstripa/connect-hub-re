# Debian 13 test installation (amd64)

This build is for trying the panel with a **new database**, not replacing a
working Connect Hub instance. There is no data import. The existing panel,
service, ports and database are not modified. The test service only accepts
loopback traffic and does not start network engines.

## Install from a successful build

1. Open the **Debian alpha package** workflow in GitHub Actions, and select a
   successful run on `main` for the intended commit. Copy the complete
   installation line from that run's summary. It pins the source commit,
   verifies both SHA-256 checksums, and downloads a prebuilt package. There is
   no Rust toolchain or build step on the server.
2. Run the line on Debian 13 amd64 as root from an interactive Bash SSH session
   on a disposable VM or a server with a separate testing port. The private
   GitHub Actions download needs a fine-grained token with **Actions: read**
   on this repository. The command can reuse `gh` authentication or reads the
   token without echoing it and does not save it. Do not copy tokens into chat
   or into the installation line. The runner artifact expires after 30 days.
3. Set a new administrator password when prompted. By default the service
   uses `127.0.0.1:18080`; pass `--port NUMBER` for a different unused port.
   From your own computer, open an SSH local port forward to that server,
   using the same port locally and remotely, and open
   `http://127.0.0.1:18080` in the browser. Do not publish this alpha port.

The optional switches are independent:
- `--bbr` selects BBR if the kernel supports it. It does not change qdisc
  settings or overwrite an existing Connect Hub RE sysctl drop-in.
- `--swap-gib 1` creates a persistent 1 GiB swap file only when no swap is
  already active and there is sufficient disk space.
- `--fail2ban` enables protection for **SSH**, not the web console. An active
  existing SSH jail is retained. The installer does not change SSH itself.

Remove any of these flags if you want to test without changing that host-wide
setting. `--package PATH` also accepts an operator-supplied .deb with the
matching `--sha256`. `--url` is reserved for an official checksum-pinned
GitHub release asset; no public test or production release is created by CI.

If the setup stops, read `journalctl -u connect-hub-re`. The installer never
overwrites an existing RE database or starts the old panel's services. It
keeps files created before a failure for inspection. To stop the new test
panel, use `systemctl disable --now connect-hub-re`; this does not remove its
data or undo separately approved host-wide options. Upgrades and package
removal are not part of this test installer.
