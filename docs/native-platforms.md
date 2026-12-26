# Native Linux platform candidates

The architecture stage builds separately for amd64 and arm64. The package
builder requires the native ELF machine and dpkg architecture to agree and
sets its glibc dependency using the executable's actual version requirements.
Unknown dynamic-library dependencies are rejected.

The workflow `native-platforms.yml` builds the common browser-targeted WASM/JS assets on Ubuntu 24.04, then builds each native server on Ubuntu 22.04 hosts
and exercises the exact package on disposable systemd guests running Debian
13 and Ubuntu 22.04, 24.04 and 26.04 (the standard-security-maintenance
Ubuntu LTS set as of December 2026). Ubuntu Pro/ESM and legacy coverage are
a separate compatibility question; this candidate does not assert such
support. See https://ubuntu.com/security/esm for the vendor's lifecycle.

The initial platform gate verifies actual package installation, panel service
startup and restart, HTTPS-independent loopback login, persisted session and
absence of unintended network-core activation. A separate clean guest runs
the actual interactive candidate installer with a verified native local
package, checks login and restart, and revalidates the provisioned identities. The workflow preserves
verified candidate files rather than publishing a release. An earlier candidate
(run 51937999067) passed amd64 on all four target operating systems. ARM64
server compilation succeeded but browser post-processing failed because the
prebuilt wasm-bindgen executable required glibc 2.38; the separate common
browser build avoids that build-tool dependency on the ARM64 server host.
The restructured workflow subsequently passed both native package matrices on the four standard-support target Linux systems (run 51964588814). The expanded worker setup matrix still requires acceptance. On run 51967692162, ARM64 completed setup on Debian 13 and Ubuntu 22.04/24.04, then the Ubuntu 26.04 fixture supplied a symbolic link rather than the required regular executable. The fixture now resolves the source path; production input checks remain strict.
The updated workflow adds an exact-native source package upgrade and a
forced-failure rollback fixture on every target OS/architecture. Advanced HTTPS
and private-network upgrade paths remain gated to Debian 13 amd64; other
platforms accept only the standard isolated topology pending further tests. This is not a
claim that the public bootstrap, guided HTTPS installer, update transaction, HTTPS
setup, or protocol-specific binary downloads are compatible on every
platform. Their architecture-specific assets, hashes and integration tests
must be completed before widening the stable installer's support declaration.


For the 1.0.6 installer gate, each native matrix also exercises the public
launcher against an isolated HTTPS download fixture serving the exact native
package and guided script, with real TLS trust, redirects, fresh installation,
generated credentials and restart checks. Debian uses Russian with optional
BBR/Fail2ban; Ubuntu uses English, including a locally trusted DNS certificate
on Ubuntu 24.04. A live external ACME transaction and kernel swap activation
are not asserted by an isolated container. Advanced protocol publication
remains limited to the previously verified topology. The installer does not
expand advanced upgrade support.

Ubuntu 22.04 does not provide a Caddy package in its stock repositories.
The native stable package therefore bundles Caddy 2.11.9 from the official
architecture-specific GitHub release archive, verified against the upstream
release asset digest during CI. The license and source archive digest are
included; no vendor APT repository or extra service is installed on the host.
