# Connect Hub original interface restoration

Reference: the owner's two iPhone screenshots of the original and Rust panels, and the original Connect Hub v1.3.1 source at e8e2f45. This is native Leptos/Rust UI work, not a React/Go frontend compatibility layer.

- The original navigation has two primary tabs and four utilities. No version string or duplicate sidebar is shown in its header.
- The Overview starts with the original four CPU, memory, swap and disk tiles in a two-column mobile grid, with actual windowed histories, averages, peak values and load averages. Desktop uses four columns. The resource range selector offers 2/5/30 minutes and 1/6/12 hours. History is collected every five seconds, bounded to twelve hours and is not preserved over a server restart.
- Active keys display only activity actually measured by an existing engine or real counter deltas. Some protocols do not provide a complete live activity observation; absent data is explicitly marked rather than treated as zero. The server interface throughput sums non-loopback interface counters.
- the original card visual system, local Onest font, dark/light themes, search, settings navigation, mobile connection card list, all-keys view and update center use the existing independent Rust endpoints. The installer, protocol workers, data storage and maintenance authorization are unchanged.
- The bundled font is Onest, copied byte-identically from the original project: SHA-256 `313b9bd15549c597b757f0793b502cb73558739b7862aee2a3d896dd8835579f`, published by the Onest authors under SIL OFL 1.1. See `crates/web/assets/ONEST-OFL.txt`.

## Acceptance

Use a real compiled WASM build and native Rust server with a disposable database. Test login, actual metrics and history, header and two-column device layout at 390px and four-column desktop layout, key view, rearrangement and persistence, theme and search, all settings sections, and regression tests for existing connection/client CRUD and maintenance. The browser test captures actual rendered overview and settings screenshots. The original interface is the visual reference; screenshots with generated fixture data must not be used as evidence of live traffic.

This document does not assert entire legacy feature parity. Typed controls now expose supported native adapter settings while retaining the advanced JSON editor. Protocol-specific editors and unsupported legacy features still need independent acceptance against the original implementation.
