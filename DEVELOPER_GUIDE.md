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
|  - actions_amneziawg.conf: Maps start, stop, restart, configure, show, gen_keypair actions        |
|  - Jinja2 Templates: +TARGETS -> /usr/local/etc/amneziawg/awgX.conf (Dynamic INI generation)     |
|  - System Hooks: plugins.inc.d/amneziawg.inc (Registers virtual interface ^awg, interface group, CARP)|
|  - Backend Script Cluster (/usr/local/opnsense/scripts/amneziawg/):                              |
|    * awg-service-control.php: Instance lifecycle, routing injection, socket liveness self-healing  |
|    * awg_uapi.py: Pure Python native UAPI client (syncconf, set, showconf)                      |
|    * awg_show.py: Aggregates runtime UAPI metrics across instances into structured JSON           |
|    * gen_keypair.py: X25519 keypair generation, PSK, HeaderProtectionKey & obfuscation generator   |
|    * reresolve-dns.py: Periodic DNS refresh & UAPI hot-update for stale endpoints                  |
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
| *(Internal Cmd)* | `replace_peers` | `true` | Removes unlisted peers during synchronization |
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
plugins/net/amneziawg/
├── Makefile                                     # FreeBSD plugin Makefile (defines PLUGIN_NAME, VERSION, dependencies)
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
        │       │           │   └── ServiceController.php # Service reconfigure & session diagnostics show API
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
        │       │           │   └── ACL.xml               # Menu & API ACL access control definitions
        │       │           ├── FieldTypes/
        │       │           │   ├── ClientField.php       # Builds Peer <-> Instance topology backreferences
        │       │           │   └── ServerField.php       # Derives awgX names, cnf/stat/sock file paths
        │       │           ├── Menu/
        │       │           │   └── Menu.xml              # Left sidebar navigation registration (VPN -> AmneziaWG)
        │       │           ├── Migrations/
        │       │           │   └── M1_0_0.php            # Model data migration
        │       │           ├── Client.php                # Peer business model (validates keepalive range)
        │       │           ├── Client.xml                # Peer XML schema
        │       │           ├── General.php               # Global business model
        │       │           ├── General.xml               # Global XML schema
        │       │           ├── Server.php                # Instance model (with AWG 3.1 deep cross-validation)
        │       │           └── Server.xml                # Instance XML schema (with config injection prevention)
        │       └── views/
        │           └── OPNsense/
        │               └── Amneziawg/
        │                   ├── diagnostics.volt          # Diagnostics table view
        │                   └── general.volt              # Unified instance/peer/generator management view
        ├── scripts/
        │   └── amneziawg/
        │       ├── awg-service-control.php      # Tunnel lifecycle, reload, routing & socket liveness self-healing
        │       ├── awg_show.py                  # Batched UAPI metric aggregator returning JSON
        │       ├── awg_uapi.py                  # Pure Python UAPI client (with whitelist & HTML unescape)
        │       ├── gen_keypair.py               # X25519, PSK, HeaderProtectionKey & gold obfuscation generator
        │       └── reresolve-dns.py             # Periodic DNS re-resolution for stale endpoints
        ├── service/
        │   ├── conf/
        │   │   └── actions.d/
        │   │       └── actions_amneziawg.conf    # configd action command definitions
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
Output package: `/usr/plugins/net/amneziawg/work/pkg/os-amneziawg-3.1.0_5.pkg`.

---

### 3. Cross-Platform Packaging on Windows (`build_pkg.py`)
A pure Python cross-platform builder `build_pkg.py` is included in the project root:
- **Mechanism**: Reads `Makefile` and `pkg-descr`, scans `src/` to compute `1$<sha256>` hashes, normalizes CRLF line endings to Unix LF, uses `tarfile.USTAR_FORMAT` with leading slashes (`/usr/local/...`), and sets `root:wheel` permissions.
- **Command** (Run in Windows Terminal):
  ```powershell
  python build_pkg.py
  ```
- **Outputs**:
  - `work/pkg/os-amneziawg-3.1.0_5.pkg` (Zstandard format)
  - `work/pkg/os-amneziawg-3.1.0_5.txz` (XZ format)
- **Automated Tests**:
  ```powershell
  python -m unittest discover -s tests -v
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

## 6. Security Standards & Validation Rules

When developing or extending features, adhere strictly to the following protocol and security constraints:

### 1. CPS Tag Compatibility Rule
- **Allowed Tags**: `<b>`, `<t>`, `<r>`, `<rc>`, `<rd>`.
- **Forbidden Tag `<c>`**: `<c>` (counter) is an experimental Linux kernel feature. All official desktop and mobile clients (`amneziawg-go`) lack support for `<c>`, resulting in `IPC error -22` crashes.
- **MTU Limit**: Total computed bytes for individual CPS signature packets must **not exceed the interface MTU (default 1280)**. `Server.php` includes strict cumulative byte calculations.

### 2. Header Protection & Magic Headers
- When `HeaderProtectionKey` is configured, ChaCha20 encrypts headers, requiring `S1 ~ S4` to be `>= 12` bytes.
- Under Header Protection, `H1 ~ H4` should be set to `1, 2, 3, 4` for optimal performance and zero collision risk.

### 3. Trailer & Prefix Symmetry
- With `RandomTrailers = on`, `S1, S2, S3, S4` should be set to identical values (recommended `24 ~ 64` bytes) to prevent packet type misidentification.
- Without RandomTrailers, `S1 + 56 != S2` must hold to prevent initiation and response size collisions.

### 4. Injection & Traversal Defense
- Interface names are strictly validated against `^awg[0-9]{1,4}$`.
- XML string fields enforce `<AllowNewlines>N</AllowNewlines>` to prevent INI file injection attacks.
