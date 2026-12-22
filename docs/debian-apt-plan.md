# Debian OS update plan
The authenticated GET `/api/v1/maintenance/os-plan` and Settings > OS updates
display candidate package names, architectures, installed and candidate
versions, and the APT security pattern's designation, based only on the local
package indexes.

The panel compares a no-new-package `apt-get -s --no-download upgrade`
simulation with the corresponding `--with-new-pkgs` simulation. An existing
candidate can be direct, present in the expanded plan, or kept back. The
expanded plan's new packages are listed separately, not counted as upgrades.
No removals are accepted as a valid plan. Dependency changes may affect the
entire plan rather than a single candidate.

The APT security pattern identifies versions that are security updates or
supersede security updates in configured local sources; this is not a
vulnerability audit, signature check of an uninstalled package, or an
independent validation of third-party origins. The tool uses fixed, bounded
commands without root privileges, downloads or APT cache writes. Missing
indexes, unexpected command output, inaccessible configuration or conflicting
candidate sets produce unknown rather than a fabricated zero. Simulations
are unlocked and can go stale; the second candidate list must agree with the
first, but the result is not an atomic or authorized installation transaction.
No package install, update of remote indexes, removal, reboot or privilege
escalation is performed by this endpoint.

References: [APT simulation and dependency semantics](https://manpages.debian.org/trixie/apt/apt-get.8.en.html),
[APT candidate and security patterns](https://manpages.debian.org/trixie/apt/apt-patterns.7.en.html).

## Local, explicitly authorized operating-system maintenance

The installed Rust CLI exposes fixed Debian 13 maintenance actions in a
trusted root terminal. The web service remains unprivileged and cannot
execute them, and no new sudo rule, root socket or background job is
installed:

```bash
/usr/lib/connect-hub-re/connect-hub os-maintenance refresh
/usr/lib/connect-hub-re/connect-hub os-maintenance security-direct
/usr/lib/connect-hub-re/connect-hub os-maintenance upgrade-direct
/usr/lib/connect-hub-re/connect-hub os-maintenance upgrade-with-dependencies
```

Refresh requires the word `REFRESH`: it runs a real APT index refresh
and reports failure if any configured source fails. Each upgrade requires
`APPLY` after showing the exact selected versions, unselected candidates
and any proposed new packages. Security-direct selects only locally
designated security upgrades in the direct plan; the exact version
simulation must not add packages or change any other candidate. Security
updates requiring dependency changes or kept back are reported, not
silently included or claimed installed. For this exact installed-only
selection, Debian 13's [APT state-change logic](https://github.com/Debian/apt/blob/3.0.3/apt-pkg/depcache.cc)
is used with the documented automatic-mark option so explicitly updating
an automatic package does not make it manually installed. The fixture
checks the existing auto/manual classification. The other modes use Debian's
normal upgrade or with-new-packages upgrade. Every upgrade forbids removal,
clears inherited APT environment overrides, repeats the read-only plan and
exact simulation after confirmation, runs native interactive APT without
assume-yes, and verifies the selected installed versions afterwards.

The operator must review APT's own final plan/prompt and any conffile
decisions. APT simulations are unlocked: this is not an atomic package
transaction, an independent security audit or a rollback mechanism.
Configured repositories and root-owned APT policy still matter. Packages
may restart services; no reboot or automatic upgrade is requested by this
tool. A plan containing the managed or legacy panel package itself is
refused; the verified panel updater is separate. Run in an approved
maintenance window with a restorable backup.
The browser's plan remains read-only. The installed-package fixture uses
only its own local synthetic repository, tests root/TTY rejection,
cancellation, successful refresh, security-only direct update, standard
direct update and explicitly selected new dependencies.
