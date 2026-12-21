# Windows installer development

The Rust launcher is a console executable. It passes through the same guided
Debian 13 installer over Windows OpenSSH instead of implementing a second
installation procedure. It uses the system OpenSSH client, verifies the
bootstrap against a pinned revision and digest, requires SSH host key
verification and does not prompt for, capture or save the SSH password.
The account must be able to run the installer as root directly or with sudo.

This is not a distributable release. The verification workflow compiles the
native launcher and also attempts a full installation into a fresh Debian 13
WSL2 guest. The latter job requires working nested virtualization on the Windows
runner. It uses a fresh SSH identity, trusts only a host key read directly from
the guest and verifies the resulting HTTPS login with the guest's fixture
certificate. It does not publish an executable or test a production network or
public certificate. A compiler-only pass is not the Windows release gate.
