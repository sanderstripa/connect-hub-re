# Windows installer development

The Rust launcher is a console executable. It passes through the same guided
Debian 13 installer over Windows OpenSSH instead of implementing a second
installation procedure. It uses the system OpenSSH client, verifies the
bootstrap against a pinned revision and digest, requires SSH host key
verification and does not prompt for, capture or save the SSH password.
The account must be able to run the installer as root directly or with sudo.

This is not a distributable release. The Windows workflow compiles and tests the
launcher; it does not yet verify a clean remote Debian installation from an
interactive Windows host. Do not mark the Windows release gate passed based on
this workflow alone.
