# os-amneziawg: Core Architecture & Developer Guide

This guide is intended for maintainers and secondary developers contributing to the `os-amneziawg` plugin. It details the layered architecture, core data flows, UAPI control plane protocol, complete directory structure, and engineering workflows for building and testing on FreeBSD and Windows.

---

## Table of Contents

- [1. System Architecture Overview](#1-system-architecture-overview)
- [2. End-to-End Data Flow & Lifecycle Sequence](#2-end-to-end-data-flow--lifecycle-sequence)
- [3. UAPI Protocol Specification](#3-uapi-protocol-specification)
- [4. Complete Codebase Structure & File Mapping](#4-complete-codebase-structure--file-mapping)
- [5. Build, Packaging & Debugging Guide](#5-build-packaging--debugging-guide)
  - [1. Compiling `amneziawg-go` for FreeBSD](#1-compiling-amneziawg-go-for-freebsd)
  - [2. Standard Packaging on FreeBSD / OPNsense (`make package`)](#2-standard-packaging-on-freebsd--opnsense-make-package)
  - [3. Cross-Platform Packaging on Windows (`build_pkg.py`)](#3-cross-platform-packaging-on-windows-build_pkgpy)
  - [4. Development Live Mount Debugging (`make mount`)](#4-development-live-mount-debugging-make-mount)
  - [5. Git Commit Hygiene (Anonymous Identity & UTC Timestamps)](#5-git-commit-hygiene-anonymous-identity--utc-timestamps)
- [6. Security Standards & Validation Rules](#6-security-standards--validation-rules)

---

## 1. System Architecture Overview

`os-amneziawg` strictly adheres to OPNsense's Phalcon MVC + configd design philosophy, partitioned into four interacting layers:

```text
+--------------------------------------------------------------------------------------------------+
|                                1. Presentation Layer (Web GUI)                                    |
|  - Volt Templates: general.volt (Main management view), diagnostics.volt (Status view)            |
|  - Frontend UI: jQuery Bootgrid (Async dynamic tables), Bootstrap Select, jquery.qrcode.js (QR rendering) |
|  - Dashboard Extension: Amneziawg.js (Modern Dashboard card based on BaseTableWidget)             |
+------------------------------------------------+-------------------------------------------------+
                                                 | Phalcon RESTful JSON API (/api/amneziawg/*)
+------------------------------------------------v-------------------------------------------------+
|                              2. Business Logic & Model Layer (Phalcon MVC)                        |
|  - Controllers: ServerController, ClientController, GeneralController, ServiceController        |
|  - Data Models: Server.xml/php, Client.xml/php, General.xml/php                                  |
|  - Custom FieldTypes:                                                                            |
|    * ServerField.php: Dynamically derives virtual/volatile properties (interface=awgX, sockFilename) |
|    * ClientField.php: Establishes bidirectional many-to-many Peer <-> Instance topology             |
|  - Cross-Validation Engine (Server::performValidation): Validates Jmax<=MTU, H1-H4 no overlap, etc. |
+------------------------------------------------+-------------------------------------------------+
                                                 | configd Unix Socket (/var/run/configd.socket)
+------------------------------------------------v-------------------------------------------------+
|                         3. Orchestration & Service Integration Layer (configd & Templates)       |
|  - actions_amneziawg.conf: Maps start, stop, restart, status, health, configure, show, gen_* actions|
|  - Jinja2 Templates: +TARGETS -> /usr/local/etc/amneziawg/awgX.conf (Dynamic INI generation)     |
|  - System Hooks: plugins.inc.d/amneziawg.inc (Registers virtual interface ^awg, interface group, CARP)|
|  - Backend Script Cluster (/usr/local/opnsense/scripts/amneziawg/):                              |
|    * awg-service-control.php: Instance lifecycle, incremental routes, CARP standby stop, status  |
|    * awg_common.py: Shared UAPI socket client, in-process X25519 (cryptography/RFC 7748) & norms |
|    * awg_uapi.py: Pure Python differential UAPI client (syncconf, showconf, showhandshake, health) |
|    * awg_show.py: Aggregates runtime UAPI metrics across instances into structured JSON           |
|    * gen_keypair.py: In-process CSPRNG X25519 keypair, PSK, HPK & AWG 3.1 obfuscation generator  |
|    * reresolve-dns.py: In-process UAPI DNS refresh for stale hostname endpoints                  |
+------------------------------------------------+-------------------------------------------------+
                                                 | UAPI Unix Domain Socket & FreeBSD System Calls
+------------------------------------------------v-------------------------------------------------+
|                         4. FreeBSD Kernel Stack & Data Plane Layer (OS Layer)                    |
|  - /usr/local/bin/amneziawg-go (Userspace Daemon):                                               |
|    * Opens /dev/tun -> Sets TUNSIFHEAD & IFF_BROADCAST | IFF_MULTICAST -> Disables ND6 IPv6 LL   |
|    * Renames interface to awgX via SIOCSIFNAME -> Creates /var/run/amneziawg/awgX.sock          |
|    * Watches socket deletion via kqueue for graceful shutdown and SIOCIFDESTROY                  |
|  - System Stack: /sbin/ifconfig (IP/alias/MTU), /sbin/route (CIDR/gateway routing), pf (Firewall)  |
+--------------------------------------------------------------------------------------------------+
```

---

## 2. End-to-End Data Flow & Lifecycle Sequence

When an administrator modifies instance configurations in the Web UI and clicks **Apply**:

```text
Admin Web GUI        API Controller       Model/Config.xml       configd Engine       Service Control      UAPI Socket      amneziawg-go
     │                     │                     │                     │                     │                  │                 │
     │ 1. POST JSON Form   │                     │                     │                     │                  │                 │
     ├────────────────────>│                     │                     │                     │                  │                 │
     │                     │ 2. validate & save  │                     │                     │                  │                 │
     │                     ├────────────────────>│                     │                     │                  │                 │
     │                     │ (performValidation) │                     │                     │                  │                 │
     │ 3. Apply Reconfig   │                     │                     │                     │                  │                 │
     ├────────────────────>│                     │                     │                     │                  │                 │
     │                     │ 4. template reload  │                     │                     │                  │                 │
     │                     ├──────────────────────────────────────────>│                     │                  │                 │
     │                     │                     │                     │ 5. Render Jinja2    │                  │                 │
     │                     │                     │                     │───> awgX.conf       │                  │                 │
     │                     │ 6. configd amneziawg configure            │                     │                  │                 │
     │                     ├──────────────────────────────────────────>│                     │                  │                 │
     │                     │                     │                     │ 7. Execute php      │                  │                 │
     │                     │                     │                     │────────────────────>│                  │                 │
     │                     │                     │                     │                     │ 8. Socket probe  │                 │
     │                     │                     │                     │                     │ (amneziawg_socket_alive)           │
     │                     │                     │                     │                     │ [If down]        │                 │
     │                     │                     │                     │                     │ 9. Fork daemon   │                 │
     │                     │                     │                     │                     │───────────────────────────────────>│
     │                     │                     │                     │                     │                  │    (Create TUN) │
     │                     │                     │                     │                     │                  │<───(awgX.sock)  │
     │                     │                     │                     │                     │ 10. awg_uapi.py  │                 │
     │                     │                     │                     │                     │     syncconf     │                 │
     │                     │                     │                     │                     │─────────────────>│                 │
     │                     │                     │                     │                     │                  │ 11. IpcSet      │
     │                     │                     │                     │                     │                  │────────────────>│
     │                     │                     │                     │                     │                  │<──(errno=0)─────┤
     │                     │                     │                     │                     │ 12. ifconfig     │                 │
     │                     │                     │                     │                     │     IP / MTU     │                 │
     │                     │                     │                     │                     │ 13. route add    │                 │
     │                     │                     │                     │                     │ 14. Write .stat  │                 │
     │ 15. JSON Response   │                     │                     │                     │                  │                 │
     │<────────────────────┤                     │                     │                     │                  │                 │
```

---

## 3. UAPI Protocol Specification

AmneziaWG 3.1 userspace daemons do not use `netlink`. Instead, they communicate via line-oriented plaintext Unix Domain Sockets (`/var/run/amneziawg/<ifname>.sock`).

### 1. Request Formatting Rules
- **Configuration Update (`set=1`)**: Begins with `set=1\n`, followed by `key=value\n` lines, terminated by a blank line `\n\n`.
- **Configuration Query (`get=1`)**: Sends `get=1\n\n`. The daemon responds with key-value lines ending in a blank line, terminated by `errno=0\n\n`.
- **State Machine Boundary (Device vs. Peer)**:
  In `amneziawg-go/device/uapi.go`, **upon encountering the first `public_key=` line, the state machine permanently switches from Device configuration mode to Peer configuration mode**. Therefore: **All interface-level obfuscation and base parameters must be sent before any `public_key=` line**.

### 2. Field Mapping Table (AmneziaWG 3.1 Full UAPI Parameters)

| INI Config Key | UAPI Socket Protocol Key | Data Type & Format | Description |
| :--- | :--- | :--- | :--- |
| `PrivateKey` | `private_key` | 64-char lowercase Hex string | Derived from 32-byte Base64 private key |
| `ListenPort` | `listen_port` | `uint16` integer (1~65535) | UDP listening port |
| `FwMark` | `fwmark` | `uint32` integer | Firewall mark |
| *(Internal Peer Cmd)* | `remove` | `true` | Removes deleted peers during differential `syncconf` (without `replace_peers=true`, preserving active roaming sessions) |
| `Jc` | `jc` | `uint32` integer (0~128) | Junk packet count |
| `Jmin` | `jmin` | `uint32` integer | Minimum junk size (recommended 8) |
| `Jmax` | `jmax` | `uint32` integer | Maximum junk size (recommended 80, < MTU) |
| `S1` | `s1` | `uint16` integer | Init prefix length (>= 12 when Header Protection is active) |
| `S2` | `s2` | `uint16` integer | Response prefix length (S1=S2=S3=S4 recommended with Random Trailers) |
| `S3` | `s3` | `uint16` integer | Cookie prefix length (>= 12 when Header Protection is active) |
| `S4` | `s4` | `uint16` integer | Data prefix length (>= 12 when Header Protection is active) |
| `H1` | `h1` | `uint32` single or `lo-hi` | Init message header ID (recommended 1 with Header Protection) |
| `H2` | `h2` | `uint32` single or `lo-hi` | Response message header ID (recommended 2) |
| `H3` | `h3` | `uint32` single or `lo-hi` | Cookie message header ID (recommended 3) |
| `H4` | `h4` | `uint32` single or `lo-hi` | Transport message header ID (recommended 4) |
| `I1` ~ `I5` | `i1` ~ `i5` | CPS tag format text | Restricted to `<b>`, `<t>`, `<r>`, `<rc>`, `<rd>` tags |
| `HeaderProtectionKey`| `header_protection_key`| 64-char lowercase Hex string | 32-byte ChaCha20 header protection key |
| `ContentPaddingAddition`| `content_padding_addition`| `uint16` single or `lo-hi` | Random payload padding range |
| `RekeyAfterTime` | `rekey_after_time` | `uint16` single or `lo-hi` | Re-handshake interval range (sec) |
| `RekeyTimeout` | `rekey_timeout` | `uint16` single or `lo-hi` | Handshake retry timeout range (sec) |
| `RejectAfterTime` | `reject_after_time` | `uint16` single or `lo-hi` | Session key expiration range (sec) |
| `KeepaliveTimeout`| `keepalive_timeout` | `uint16` single or `lo-hi` | Passive keepalive wait range (sec) |
| `MaxHandshakeAttempts`| `max_handshake_attempts`| `uint16` single or `lo-hi` | Max handshake retry count range |
| `RandomTrailers` | `random_trailers` | `true` / `false` | Random trailer padding toggle |
| `DisableCookies` | `disable_cookies` | `true` / `false` | Active probing defense (suppress Cookie Reply) |
| `PublicKey` (Peer) | `public_key` | 64-char lowercase Hex string | Peer public key |
| `PresharedKey` (Peer)| `preshared_key` | 64-char lowercase Hex string | Pre-shared key (PSK) |
| `Endpoint` (Peer) | `endpoint` | `IP:Port` string | Must be resolved IP format, no hostnames |
| `AllowedIPs` (Peer) | `allowed_ip` | Multi-line CIDR (one per line) | Allowed networks passing through tunnel |
| `PersistentKeepalive` | `persistent_keepalive_interval`| `uint16` single or `lo-hi` | Keepalive heartbeat interval (e.g., `15-30`) |

---

## 4. Complete Codebase Structure & File Mapping

```text
.github/workflows/ci-release.yml                 # Automated PHP lint/validation tests, Python tests, pkg build & multi-arch Go release
build_pkg.py                                     # Cross-platform FreeBSD .pkg/.txz builder (reads plugin hooks directly)
tests/
├── test_amneziawg.py                            # Python unit, differential UAPI, schema contract & archive integrity suite
└── test_validation.php                          # Standalone PHP validation test suite for Server.php & Client.php

plugins/net/amneziawg/
├── +POST_INSTALL.pre                            # Pre-creates 0750 /usr/local/etc/amneziawg before template reload
├── +PRE_DEINSTALL.pre                           # Cleanly stops running amneziawg-go daemons prior to uninstall
├── Makefile                                     # FreeBSD plugin Makefile (PLUGIN_NAME, VERSION, PLUGIN_NO_ABI=yes)
├── pkg-descr                                    # Plugin detailed description
└── src/                                         # Maps to target system /usr/local/ root
    ├── etc/
    │   ├── inc/
    │   │   └── plugins.inc.d/
    │   │       └── amneziawg.inc                # OPNsense system hooks (device prep, interface group, CARP, HA sync)
    │   └── rc.syshook.d/
    │       └── carp/
    │           └── 20-amneziawg                 # CARP Master/Backup event trigger script
    └── opnsense/
        ├── mvc/
        │   └── app/
        │       ├── controllers/
        │       │   └── OPNsense/
        │       │       └── Amneziawg/
        │       │           ├── Api/
        │       │           │   ├── ClientController.php  # Peer CRUD, PSK generation, Peer Generator endpoints
        │       │           │   ├── GeneralController.php # Global settings API
        │       │           │   ├── ServerController.php  # Instance CRUD, keypair gen, obfuscation API
        │       │           │   └── ServiceController.php # Service reconfigure, health pre-flight check & diagnostics show API
        │       │           ├── forms/
        │       │           │   ├── dialogConfigBuilder.xml        # Peer generator form
        │       │           │   ├── dialogEditAmneziawgClient.xml  # Peer edit form (with keepalive range support)
        │       │           │   ├── dialogEditAmneziawgServer.xml  # Instance edit form (with AWG 3.1 sections)
        │       │           │   └── general.xml                    # Global switch form
        │       │           ├── DiagnosticsController.php # Status diagnostics controller (/ui/amneziawg/diagnostics)
        │       │           └── GeneralController.php     # Main management controller (/ui/amneziawg/general)
        │       ├── models/
        │       │   └── OPNsense/
        │       │       └── Amneziawg/
        │       │           ├── ACL/
        │       │           │   └── ACL.xml               # Least-privilege Menu & API ACL access control rules
        │       │           ├── FieldTypes/
        │       │           │   ├── ClientField.php       # Builds Peer <-> Instance topology backreferences
        │       │           │   └── ServerField.php       # Derives awgX names, cnf/stat/sock/pid file paths
        │       │           ├── Menu/
        │       │           │   └── Menu.xml              # Left sidebar navigation registration (VPN -> AmneziaWG)
        │       │           ├── Client.php                # Peer business model (validates 32B keys & keepalive range)
        │       │           ├── Client.xml                # Peer XML schema
        │       │           ├── General.php               # Global business model
        │       │           ├── General.xml               # Global XML schema
        │       │           ├── Server.php                # Instance model (pure read-only AWG 3.1 cross-validation)
        │       │           └── Server.xml                # Instance XML schema (with config injection prevention)
        │       └── views/
        │           └── OPNsense/
        │               └── Amneziawg/
        │                   ├── diagnostics.volt          # Diagnostics table view
        │                   └── general.volt              # Unified instance/peer/generator view + daemon health banner
        ├── scripts/
        │   └── amneziawg/
        │       ├── awg-service-control.php      # Tunnel lifecycle, incremental routes, CARP standby stop & status
        │       ├── awg_common.py                # Shared UAPI socket I/O, normalizers & in-process X25519 derivation
        │       ├── awg_show.py                  # Batched UAPI metric aggregator returning JSON
        │       ├── awg_uapi.py                  # Differential UAPI client (path whitelist, Fail-Fast <c>, binary health)
        │       ├── gen_keypair.py               # In-process CSPRNG X25519, PSK, HPK & gold obfuscation generator
        │       └── reresolve-dns.py             # In-process UAPI DNS re-resolution for stale hostname endpoints
        ├── service/
        │   ├── conf/
        │   │   └── actions.d/
        │   │       └── actions_amneziawg.conf    # configd action command definitions (start/stop/restart/status/health/...)
        │   └── templates/
        │       └── OPNsense/
        │           ├── Amneziawg/
        │           │   ├── +TARGETS                  # Configuration output target mapping
        │           │   └── amneziawg-server.conf     # awgX.conf Jinja2 rendering template
        │           └── Syslog/
        │               └── local/
        │                   └── amneziawg.conf        # syslog-ng local log filter rules
        └── www/
            └── js/
                └── widgets/
                    ├── Metadata/
                    │   └── Amneziawg.xml             # Dashboard widget metadata (binds ACL endpoints)
                    └── Amneziawg.js                  # OPNsense home dashboard real-time monitoring card
```

---

## 5. Build, Packaging & Debugging Guide

### 1. Compiling `amneziawg-go` for FreeBSD
For cross-compiling on workstation environments (aligned with `v3.1.20261116`):

**Linux / macOS (Bash / Zsh):**
```bash
cd amneziawg-go

# FreeBSD 64-bit Intel/AMD:
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o amneziawg-go .

# FreeBSD 64-bit ARM (e.g. Netgate ARM appliances):
GOOS=freebsd GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o amneziawg-go-arm64 .
```

**Windows (PowerShell):**
```powershell
cd amneziawg-go

# FreeBSD 64-bit Intel/AMD:
$env:GOOS="freebsd"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -trimpath -ldflags="-s -w" -o amneziawg-go .

# FreeBSD 64-bit ARM:
$env:GOOS="freebsd"; $env:GOARCH="arm64"; $env:CGO_ENABLED="0"
go build -trimpath -ldflags="-s -w" -o amneziawg-go-arm64 .
```

**Windows (CMD):**
```cmd
cd amneziawg-go
set GOOS=freebsd && set GOARCH=amd64 && set CGO_ENABLED=0 && go build -trimpath -ldflags="-s -w" -o amneziawg-go .
```
Place the resulting binary at `/usr/local/bin/amneziawg-go` with `0755` permissions on OPNsense.

---

### 2. Standard Packaging on FreeBSD / OPNsense (`make package`)
When building directly inside a FreeBSD environment containing the OPNsense `plugins` source tree:
```sh
cd /usr/plugins/net/amneziawg

# 1. Syntax & lint checks
make lint
make style
make sweep

# 2. Verify plist integrity
make plist

# 3. Generate package
make package
```
Output package: `/usr/plugins/net/amneziawg/work/pkg/os-amneziawg-3.1.0_6.pkg`.

---

### 3. Cross-Platform Packaging on Windows / Linux (`build_pkg.py`)
A pure Python cross-platform builder `build_pkg.py` is included in the project root:
- **Mechanism**: Reads `Makefile`, `pkg-descr`, `+POST_INSTALL.pre`, and `+PRE_DEINSTALL.pre` directly (sharing a single source of truth with FreeBSD `make package`), scans `src/` to compute `1$<sha256>` hashes, normalizes CRLF line endings to Unix LF, emits arch-independent (`noarch` / `freebsd:*:*`) metadata, uses `tarfile.USTAR_FORMAT` with leading slashes (`/usr/local/...`), and sets `root:wheel` permissions.
- **Command** (Run in Windows PowerShell or Linux/macOS terminal):
  ```powershell
  python build_pkg.py
  ```
- **Outputs**:
  - `work/pkg/os-amneziawg-3.1.0_6.pkg` (Zstandard format)
  - `work/pkg/os-amneziawg-3.1.0_6.txz` (XZ format)
- **Automated Tests** (Isolated in temporary directories; never mutates `work/pkg/`):
  ```powershell
  python -m unittest discover -s tests -v
  php tests/test_validation.php
  ```

---

### 4. Development Live Mount Debugging (`make mount`)
To avoid repeatedly packaging during development, UnionFS can mount the source tree live:
```sh
cd /usr/plugins/net/amneziawg

# Mount source tree over /usr/local
make mount

# Trigger template and service reloads after editing code
configctl template reload OPNsense/Amneziawg
service configd restart

# Unmount when finished
make umount
```

---

### 5. Git Commit Hygiene (Anonymous Identity & UTC Timestamps)
To prevent leaking personal workstation identities or local timezone offsets in repository history, all commits and annotated release tags in this repository MUST use an anonymous identity (`user <user@email.com>`) and **UTC (`+0000`)** timestamps:

**Linux / macOS (Bash / Zsh):**
```bash
UTC_NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
GIT_AUTHOR_NAME="user" GIT_AUTHOR_EMAIL="user@email.com" \
GIT_COMMITTER_NAME="user" GIT_COMMITTER_EMAIL="user@email.com" \
GIT_AUTHOR_DATE="$UTC_NOW" GIT_COMMITTER_DATE="$UTC_NOW" \
  git commit -m "Your commit message"

# Annotated release tag in UTC
GIT_COMMITTER_NAME="user" GIT_COMMITTER_EMAIL="user@email.com" \
GIT_COMMITTER_DATE="$UTC_NOW" \
  git tag -a 3.1.0_6 -m "Release 3.1.0_6"
```

**Windows (PowerShell):**
```powershell
$utcNow = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$env:GIT_AUTHOR_NAME="user";     $env:GIT_AUTHOR_EMAIL="user@email.com"
$env:GIT_COMMITTER_NAME="user";  $env:GIT_COMMITTER_EMAIL="user@email.com"
$env:GIT_AUTHOR_DATE=$utcNow;    $env:GIT_COMMITTER_DATE=$utcNow
git commit -m "Your commit message"
git tag -a 3.1.0_6 -m "Release 3.1.0_6"
```

Verify before pushing that every commit and tag carries `+0000` and no personal metadata:
```bash
git log -n 5 --format="%h | A:%ai | C:%ci | %an <%ae> | %s"
git for-each-ref --format="%(refname:short) | %(taggerdate:iso8601) | %(taggername) %(taggeremail)" refs/tags
```

---

## 6. Security Standards & Validation Rules

When developing or extending features, adhere strictly to the following protocol and security constraints:

### 1. CPS Tag Compatibility Rule
- **Allowed Tags**: `<b>`, `<t>`, `<r>`, `<rc>`, `<rd>`.
- **Forbidden Tag `<c>`**: `<c>` (counter) is an experimental Linux kernel feature. All official desktop and mobile clients (`amneziawg-go`) lack support for `<c>`, resulting in `IPC error -22` crashes. Both `Server::performValidation()` (pure read-only validation without model mutation) and `awg_uapi.py` (Fail-Fast `ValueError`) reject `<c>` explicitly.
- **MTU Limit**: Total computed bytes for individual CPS signature packets must **not exceed the interface MTU (default 1280)**. `Server.php` includes strict cumulative byte calculations.

### 2. Header Protection, Timings & Magic Headers
- When `HeaderProtectionKey` is configured, ChaCha20 encrypts headers, requiring `S1 ~ S4` to be `>= 12` bytes.
- Under Header Protection, `H1 ~ H4` should be set to `1, 2, 3, 4` for optimal performance and zero collision risk.
- Custom timings enforce `RejectAfterTime.Lo > RekeyAfterTime.Hi + KeepaliveTimeout.Lo + RekeyTimeout.Lo` so sessions always rekey before key material expires.

### 3. Trailer & Prefix Symmetry
- With `RandomTrailers = on`, `S1, S2, S3, S4` should be set to identical values (recommended `24 ~ 64` bytes). `Server.php` strictly rejects mismatched `S1~S4` whenever `RandomTrailers = on` is combined with ranged `H1~H3` headers, preventing `DeterminePacketTypeAndPadding()` from misclassifying encrypted transport packets as handshakes.
- Without RandomTrailers, `S1 + 56 != S2`, `S1 + 84 != S3`, and `S2 + 28 != S3` are enforced to prevent handshake size collisions.

### 4. Least-Privilege ACL, Directory Permissions & Injection Defense
- Interface names are strictly validated against `^awg[0-9]{1,4}$`, and `awg_uapi.py` confines `.conf` reads via `os.path.realpath()` containment inside `/usr/local/etc/amneziawg/`.
- XML string fields enforce `<AllowNewlines>N</AllowNewlines>` to prevent INI file injection attacks.
- `+POST_INSTALL.pre` pre-creates `/usr/local/etc/amneziawg` with `0750` permissions before `template reload` runs, preventing world-readable secret files during initial installation.
- `ACL.xml` scopes the read-only `page-amneziawg-diagnostics` privilege strictly to `service/show`, `service/status`, `service/health`, and `general/get` (never wildcard `service/*`).
- On CARP standby (`BACKUP`/`INIT`) nodes, `awg-service-control.php` cleanly shuts down dependent `amneziawg-go` instances rather than issuing `ifconfig alias` / `route add` (preventing FreeBSD `SIOCAIFADDR` `IFF_UP` keepalive leaks and standby route pollution).
