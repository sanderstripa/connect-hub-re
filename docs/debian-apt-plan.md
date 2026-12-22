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
