# Original icon audit

Reference: Connect Hub 1.3.1 commit e8e2f45, frontend/package-lock.json.
Original package **@ant-design/icons-svg 4.6.0**, MIT (license bundled).
Tarball integrity verified against the locked SHA-512:
`PRomU725ABMf/lnQp5HiB7my1kjEbFY0D10N4lXYxK6TIB1gKjIVD5MRThpDaezLgw1D774J8eOeeDB0M6wHrQ==`.

The Rust icon renderer embeds the original SVG path coordinates and individual viewBoxes, not hand-drawn lookalikes or a new icon library.

| Area | Original icon mapping |
| --- | --- |
| AppSidebar header | Dashboard, Link, Search, Setting, Sun/Moon, GitHub (desktop only), Logout |
| Login | User, Lock, Eye/EyeInvisible |
| Overview | Dashboard, Database, Swap, Hdd, InfoCircle, Edit, Holder, Eye/EyeInvisible |
| System strip | ClockCircle, Database, Global, Eye/EyeInvisible |
| Settings tiles | Setting, BgColors, User, Safety, Setting (migration), Thunderbolt, Tool (cores), CloudServer, Api, Tool (maintenance), Experiment, CloudServer (about) |
| Settings navigation | ArrowLeft, Right |
| Connections/keys | Plus, Edit, Delete, Qrcode, Right |
| Update center | Loading, ExclamationCircle, ClockCircle, CheckCircle, Reload; Right for disclosure |
| Core controls | Reload, PlayCircle, Poweroff, ArrowUp, Tool |
| Selects | Down |

Source checks: AppSidebar.tsx, IndexPage.tsx, DashboardGrid.tsx, LoadAverage.tsx, SystemStrip.tsx, LoginPage.tsx, UpdateCenter.tsx, SecurityCard.tsx, and client/inbound row actions.

Authenticated browser checks assert the actual header and resource icon names, including the desktop GitHub icon (hidden in mobile). Each rendered canonical icon has its exact source viewBox and path geometry. Charts and QR codes are data visuals, not icons; they remain independently generated from real data. Original screens/features not present in the independent Rust edition are not claimed to have icon parity.
