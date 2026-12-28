# os-amneziawg: OPNsense AmneziaWG 3.1 Plugin

[![OPNsense](https://img.shields.io/badge/OPNsense-26.7%2B%20(Latest)-blue.svg)](https://opnsense.org)
[![AmneziaWG Protocol](https://img.shields.io/badge/AmneziaWG-v3.1-orange.svg)](https://docs.amnezia.org/documentation/amnezia-wg/)
[![License](https://img.shields.io/badge/License-BSD--2--Clause-green.svg)](LICENSE)
[![Architecture](https://img.shields.io/badge/Architecture-FreeBSD%20amd64%20%2F%20arm64-lightgrey.svg)](https://freebsd.org)

**`os-amneziawg`** is an enterprise-grade firewall plugin designed specifically for **OPNsense**. It integrates the modern censorship-resistant VPN protocol **AmneziaWG 3.1** (a DPI-resistant fork of WireGuard) deeply into the OPNsense operating system ecosystem.

This plugin provides OPNsense with out-of-the-box DPI (Deep Packet Inspection) and AI behavioral flow analysis resistance. It runs completely isolated and in parallel with OPNsense's official native WireGuard plugin—sharing zero naming collisions, instances, network devices (`awgX` vs `wgX`), interface groups, or firewall rules.

---

## Table of Contents

- [Screenshots](#-screenshots)
- [Core Features & Business Value](#-core-features--business-value)
- [AmneziaWG 3.1 Anti-Censorship Technical Specifications](#-amneziawg-31-anti-censorship-technical-specifications)
- [System Requirements](#-system-requirements)
- [Installation Guide](#-installation-guide)
  - [Step 1: Deploy the Underlying `amneziawg-go` Daemon](#step-1-deploy-the-underlying-amneziawg-go-daemon)
  - [Step 2: Install the `os-amneziawg` Plugin Package](#step-2-install-the-os-amneziawg-plugin-package)
  - [Step 3: Service Reload & System Registration](#step-3-service-reload--system-registration)
- [Configuration & Usage Guide](#-configuration--usage-guide)
  - [1. Enable the Global AmneziaWG Service](#1-enable-the-global-amneziawg-service)
  - [2. Create a Server Instance](#2-create-a-server-instance)
  - [3. Auto-Generate AmneziaWG 3.1 Gold Standard Obfuscation Parameters](#3-auto-generate-amneziawg-31-gold-standard-obfuscation-parameters)
  - [4. Export Client Configurations & QR Codes via Peer Generator](#4-export-client-configurations--qr-codes-via-peer-generator)
  - [5. Firewall Rules & Policy Routing (Optional PBR)](#5-firewall-rules--policy-routing-optional-pbr)
  - [6. Runtime Diagnostics & Dashboard Widget](#6-runtime-diagnostics--dashboard-widget)
- [Troubleshooting & FAQ](#-troubleshooting--faq)
- [License](#-license)

---

## 🖼️ Screenshots

### Native OPNsense Web UI (`VPN -> AmneziaWG -> Instances`)
Runs cleanly in parallel with OPNsense's native `IPsec`, `OpenVPN`, and `WireGuard` menus:

![OPNsense AmneziaWG Instances](docs/images/instances.png)

### Live Dashboard Widget
Real-time peer connection status (`Online` / `Stale` / `Offline`) and TX/RX traffic counters directly on the OPNsense Dashboard:

<img src="docs/images/dashboard-widget.png" alt="OPNsense AmneziaWG Dashboard Widget" width="520">

<details>
<summary><strong>More Screenshots: AmneziaWG 3.1 Magic Wand Obfuscation & Peers Management</strong></summary>

#### One-Click AmneziaWG 3.1 Anti-AI Obfuscation (`Jc`, `S1`–`S4`, `H1`–`H4`, `HeaderProtectionKey`, `CPS I1`)
<img src="docs/images/instance-obfuscation.png" alt="AmneziaWG 3.1 Obfuscation Settings" width="560">

#### Peers Management (`VPN -> AmneziaWG -> Peers`)
![OPNsense AmneziaWG Peers](docs/images/peers.png)

</details>

---

## 🌟 Core Features & Business Value

- **Native OPNsense Integration**: Fully adheres to OPNsense's standard Phalcon MVC architecture, configd asynchronous event dispatching, Jinja2 template rendering, and syslog-ng log partitioning.
- **Perfect Coexistence with Native WireGuard**: Utilizes independent namespaces (`OPNsense\Amneziawg`), virtual network interfaces (`awg0`, `awg1`...), and interface groups (`amneziawg`). You can run standard WireGuard and anti-censorship AmneziaWG simultaneously on a single firewall.
- **Full AmneziaWG 3.1 Suite**: Supports traditional AWG 1.0/2.0 features like junk packets (`Jc`) and magic headers (`H1~H4`), plus 3.1 additions including ChaCha20 header protection (`HeaderProtectionKey`), content padding additions (`ContentPaddingAddition`), custom timing ranges (`RekeyAfterTime`), random trailers (`RandomTrailers`), and active-probing cookie suppression (`DisableCookies`).
- **Gold Standard One-Click Presets**: Features an automated obfuscation parameter generator aligned with Amnezia's latest anti-censorship guidelines—instantly configuring realistic QUIC Initial handshake simulation (`I1`) and symmetric prefix padding.
- **One-Click Client Provisioning**: Built-in Peer Generator inherits all advanced obfuscation settings from the selected instance, instantly generating standard `.conf` configuration files and QR codes compatible with official Windows, Android, iOS, and macOS clients.
- **Pre-Flight Daemon Health Check**: Automatically verifies `/usr/local/bin/amneziawg-go` presence, executable permissions, host FreeBSD architecture compatibility, and AmneziaWG 3.1 UAPI capability, displaying an immediate warning banner in the Web UI if the binary is missing or outdated.
- **Zero-Disruption Differential Hot-Reload & Clean Lifecycle**: True diff-based UAPI `syncconf` preserves active peer sessions, roaming endpoints, and traffic counters during peer updates or WAN IP events; clearing obfuscation fields resets `amneziawg-go` cleanly; routes are added and removed incrementally; CARP standby nodes cleanly shut down daemons without leaking keepalives or routes; uninstall cleanly stops all daemons via `pre-deinstall`.

---

## 🛡️ AmneziaWG 3.1 Anti-Censorship Technical Specifications

| Obfuscation Mechanism | Involved Parameters | Resolved Adversarial Problem |
| :--- | :--- | :--- |
| **Custom Protocol Signature (CPS)** | `I1` (`b, t, r, rc, rd`) | Simulates legitimate QUIC v1 Initial UDP packets, tricking DPI classifiers into misidentifying the traffic as normal web/HTTP/3 activity. |
| **Header Protection** | `HeaderProtectionKey`, `S1~S4 >= 12` | Encrypts handshake and data packet headers (first 16~148 bytes) with ChaCha20, removing plaintext WireGuard message type fingerprints. |
| **Magic Headers** | `H1, H2, H3, H4` | Official alignment: keep at `1, 2, 3, 4` when Header Protection is active, yielding maximum decryption performance and zero overlap risk. |
| **Junk-train** | `Jc`, `Jmin`, `Jmax` | Bursts 4~8 random-size UDP noise packets prior to handshakes, blurring session initiation characteristics across time and size. |
| **Symmetric Prefix Padding** | `S1 = S2 = S3 = S4` | Prepends equal-length random bytes to each message type (recommended 24~64 bytes), eliminating fixed message size signatures. |
| **Content Padding Addition** | `ContentPaddingAddition` | Appends random padding to data packets, defeating statistical analysis based on WireGuard's strict 16-byte alignment rule. |
| **Custom Timings** | `RekeyAfterTime`, `KeepaliveTimeout`... | Converts handshake intervals and keepalive timeouts into randomized `lo-hi` ranges, removing periodic heartbeat spectral fingerprints. |
| **Active Probing Defense** | `DisableCookies = on` | Suppresses outgoing Handshake Cookie Reply messages, defending against active port probing by censors. |

---

## 📋 System Requirements

- **Operating System**: OPNsense **26.7+ (latest updated release required)**, built on FreeBSD 15. Older releases (including unpatched `26.7` or `24.x` / `25.x`) lack newer MVC interface registration methods—run **System -> Firmware -> Updates** before installing.
- **CPU Architecture**: `amd64` (x86_64) or `aarch64` (ARM64).
- **Dependencies**:
  - `/usr/local/bin/amneziawg-go` (AmneziaWG userspace daemon for FreeBSD).
  - Python 3.9+ and PHP 8.2+ (bundled with OPNsense).

---

## 🚀 Installation Guide

### Step 1: Deploy the Underlying `amneziawg-go` Daemon

AmneziaWG operates via a userspace TUN driver on FreeBSD. The compiled `amneziawg-go` binary must be placed at `/usr/local/bin/amneziawg-go`.

#### Option A: Download Pre-built Binary from GitHub Releases (Fastest)
Download `amneziawg-go-freebsd-amd64` (or `arm64`) directly from the [GitHub Releases](https://github.com/eleve-paik/os-amneziawg/releases) page, verify against `SHA256SUMS`, and install on OPNsense:
```sh
fetch -o /usr/local/bin/amneziawg-go https://github.com/eleve-paik/os-amneziawg/releases/download/3.1.0_6/amneziawg-go-freebsd-amd64
chmod 0755 /usr/local/bin/amneziawg-go
```

#### Option B: Cross-compile on a Workstation & Upload
On a machine with Go installed (pinned to the tested `v3.1.20261116` release):

**Linux / macOS (Bash / Zsh):**
```bash
cd amneziawg-go

# FreeBSD amd64 (x86_64)
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o amneziawg-go .

# FreeBSD arm64 (aarch64, e.g. Netgate ARM appliances)
GOOS=freebsd GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o amneziawg-go .
```

**Windows (PowerShell):**
```powershell
cd amneziawg-go

# FreeBSD amd64 (x86_64)
$env:GOOS="freebsd"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -trimpath -ldflags="-s -w" -o amneziawg-go .

# FreeBSD arm64 (aarch64)
# $env:GOOS="freebsd"; $env:GOARCH="arm64"; $env:CGO_ENABLED="0"
# go build -trimpath -ldflags="-s -w" -o amneziawg-go .
```

**Windows (Command Prompt / CMD):**
```cmd
cd amneziawg-go
set GOOS=freebsd && set GOARCH=amd64 && set CGO_ENABLED=0 && go build -trimpath -ldflags="-s -w" -o amneziawg-go .
```

Upload via SCP to your OPNsense firewall and set execute permissions:
```bash
scp amneziawg-go root@<OPNSENSE_IP>:/usr/local/bin/amneziawg-go
ssh root@<OPNSENSE_IP> "chmod 0755 /usr/local/bin/amneziawg-go"
```

#### Option C: Compile Locally on OPNsense
```sh
pkg install -y go git
git clone --branch v3.1.20261116 --depth 1 https://github.com/amnezia-vpn/amneziawg-go.git
cd amneziawg-go
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/amneziawg-go .
chmod 0755 /usr/local/bin/amneziawg-go
```

---

### Step 2: Install the `os-amneziawg` Plugin Package

Upload the pre-built package `os-amneziawg-3.1.0_6.pkg` to OPNsense:
```bash
scp work/pkg/os-amneziawg-3.1.0_6.pkg root@<OPNSENSE_IP>:/tmp/
```

Install via the FreeBSD package manager in the OPNsense terminal:
```sh
env IGNORE_OSVERSION=yes pkg add -f /tmp/os-amneziawg-3.1.0_6.pkg
```
> **Note**: The installation script automatically registers the plugin in the firmware registry (`register.php install os-amneziawg`), avoiding any "misconfigured" warnings in the Web UI. On a brand-new installation with zero instances configured yet, `Reloading template OPNsense/Amneziawg: ERR` is expected OPNsense template-engine output (0 files rendered) and turns `OK` once your first instance is created.

---

### Step 3: Service Reload & System Registration (Optional / Manual Fallback)

The `.pkg` post-install script automatically runs firmware registration, `configd` restart, model migrations, plugin hooks, and template reloads. If menus or actions do not appear immediately, run the following commands manually in the OPNsense SSH terminal:
```sh
# Restart configd to load new action definitions
service configd restart

# Execute post-install hooks and flush caches
/usr/local/etc/rc.configure_plugins POST_INSTALL

# Reload firmware and web UI menus
configctl firmware reload
```

---

## ⚙️ Configuration & Usage Guide

### 1. Enable the Global AmneziaWG Service
1. Log in to the OPNsense Web UI.
2. Navigate to **VPN -> AmneziaWG**.
3. In the bottom **General Settings** section, check **Enable**, then click **Apply**.

---

### 2. Create a Server Instance
1. Click the **Instances** tab at the top, then click the `+` button on the right to add an instance.
2. Configure basic network settings:
   - **Name**: Instance identifier (e.g., `AWG_Server`).
   - **Listen Port**: UDP port. **Pro Tip**: Avoid standard `51820`; use a common port below `9999` (e.g., `585`, `853`, `1234`).
   - **MTU**: Interface MTU. **Pro Tip**: Due to encapsulation overhead, set this strictly to **`1280`** (official recommendation) to prevent public IP packet fragmentation.
   - **Tunnel Address**: Server tunnel subnet, e.g., `10.10.10.1/24`.
   - **Private Key / Public Key**: Click the **Gear button** next to the input fields to instantly generate a Curve25519 keypair.

---

### 3. Auto-Generate AmneziaWG 3.1 Gold Standard Obfuscation Parameters
In the instance edit dialog, locate the **AmneziaWG Obfuscation (Junk & Headers)** section:
1. Click the **Magic Wand button** next to **Junk packet count (Jc)**.
2. The system will automatically populate gold-standard parameters compliant with AmneziaWG 3.1:

```ini
Jc = 5                          # 4~8 random junk packets prior to handshake
Jmin = 8                        # Minimum junk packet size
Jmax = 80                       # Maximum junk packet size (strictly < MTU)
S1 = 56                         # Init packet prefix length (>= 12)
S2 = 56                         # Resp packet prefix length (S1=S2=S3=S4)
S3 = 56                         # Cookie packet prefix length
S4 = 56                         # Data packet prefix length
H1 = 1                          # Optimal decryption header identifier under Header Protection
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xc00000000108...><t><r 48>  # QUIC v1 Initial camouflage signature (valid b, t, r tags only)
HeaderProtectionKey = ...       # 32-byte ChaCha20 header protection key
ContentPaddingAddition = 16-96  # Defeats 16-byte alignment analysis
RandomTrailers = on             # Dynamic random trailer padding
DisableCookies = on             # Active probing defense
RekeyAfterTime = 100-140        # Randomized re-handshake interval range
KeepaliveTimeout = 9-14         # Randomized keepalive timeout range
```

3. Click **Save** at the bottom of the dialog, then click **Apply** on the main page.

---

### 4. Export Client Configurations & QR Codes via Peer Generator
1. Switch to the **Peer Generator** tab.
2. Select your created instance from the **Instance** dropdown.
3. The system inherits all advanced obfuscation settings (`Jc`, `S1~S4`, `H1~H4`, `I1`, `HeaderProtectionKey`) and automatically computes the next available client IP (e.g., `10.10.10.2/32`).
4. **Endpoint**: Enter your firewall's public IP address or DDNS hostname with port (e.g., `vpn.example.com:1234`).
5. **Keepalive interval**: Defaults to the recommended dynamic range **`15-30`**.
6. **Export**:
   - **Mobile**: Scan the real-time **QR Code** using AmneziaVPN or the AmneziaWG mobile app.
   - **Desktop**: Copy the configuration text from the **Config** box, save as `client.conf`, and import into official Windows or macOS clients.
7. Click **Save** to persist the peer association.

---

### 5. Firewall Rules & Policy Routing (Optional PBR)

> **Tip**: Because `os-amneziawg` follows the exact same networking, routing, and interface-assignment model as OPNsense's native WireGuard, you can directly follow the [Official OPNsense WireGuard Documentation](https://docs.opnsense.org/manual/vpnet.html#wireguard) (Road Warrior, Site-to-Site, Selective Routing / Multi-WAN PBR, Outbound NAT, and CARP HA) — simply substitute `wgX` with `awgX` and `WireGuard (Group)` with `AmneziaWG (Group)`.

#### Unified Firewall Rule Group
The plugin automatically registers an interface group named `amneziawg`. Go to **Firewall -> Rules -> AmneziaWG (Group)** and add a pass rule to control all traffic across AWG tunnels:
- **Action**: `Pass`
- **Interface**: `AmneziaWG (Group)`
- **Protocol**: `any`
- **Source**: `any`, **Destination**: `any`

#### Assigning Dedicated Interfaces & PBR
To route specific traffic through an AWG tunnel:
1. Go to **Interfaces -> Assignments**.
2. Assign `awg0 (AmneziaWG - AWG_Server)` as a new interface (e.g., `OPT1`).
3. Check **Disable routes** in the instance configuration and specify a custom **Gateway** to integrate into OPNsense Multi-WAN PBR.

---

### 6. Runtime Diagnostics & Dashboard Widget

#### Diagnostics Page
Navigate to **VPN -> AmneziaWG -> Status** to view real-time tunnel metrics:
- Online / Stale / Offline status indicators;
- Remote peer endpoints and ports;
- Latest Handshake Age;
- Bidirectional transfer statistics (Sent / Received bytes);
- Active obfuscation summary column (`Obfuscation`, e.g., `JC=5 S1=56 I1=on HPK=on CPA=16-96 RT=on DC=on`).

#### Dashboard Widget
On the OPNsense dashboard:
1. Click **Add widget** in the upper right corner and select **AmneziaWG**.
2. The widget displays real-time connection status, handshake health, and throughput summary cards.

---

## ❓ Troubleshooting & FAQ

### Q1: No `awg0` interface appears after clicking Apply, or the Status page is empty?
This is the most common first-time deployment issue. Check in the following order:
1. **Check the Web UI health banner & verify `/usr/local/bin/amneziawg-go`**:
   The **VPN -> AmneziaWG** page automatically runs a pre-flight check against `/usr/local/bin/amneziawg-go` and displays a red/yellow warning banner if the binary is missing, non-executable, compiled for the wrong CPU architecture, or lacks AmneziaWG 3.1 UAPI support. You can also run the same check via SSH:
   ```sh
   configctl amneziawg health
   configctl amneziawg status
   ls -la /usr/local/bin/amneziawg-go
   file /usr/local/bin/amneziawg-go
   /usr/local/bin/amneziawg-go --version
   ```
   - Ensure execute permission is set (`chmod 0755 /usr/local/bin/amneziawg-go`).
   - `file` must report a FreeBSD binary for your CPU (e.g. `ELF 64-bit LSB executable, x86-64, FreeBSD`). Forgetting `GOOS=freebsd` or picking the wrong `GOARCH` during cross-compilation causes startup failure (`Exec format error`).
   - Note that upstream `amneziawg-go --version` may still display `0.0.20250522` on AWG 3.1-capable builds; `configctl amneziawg health` checks actual AWG 3.1 UAPI markers (`awg31_capable: true`) rather than relying on the version string alone.
2. **Verify enable switches**: Make sure both **Enable** (bottom General Settings) and the individual instance's **Enabled** checkbox are checked, then click **Apply**.
3. **Check runtime sockets and logs**: Verify `awg0.sock` and `awg0.pid` exist under `/var/run/amneziawg/`, and inspect **VPN -> AmneziaWG -> Log File** for errors.

### Q2: Client connects but never completes a handshake (Status stays Offline / empty Handshake Age)?
1. **WAN firewall blocks the UDP listen port**: OPNsense denies all unsolicited WAN inbound traffic by default. Go to **Firewall -> Rules -> WAN** and add a Pass rule for Protocol `UDP`, Destination `WAN address`, Destination Port = your instance's **Listen Port**.
2. **Mismatched AmneziaWG version or parameters**:
   - `S1~S4`, `H1~H4`, `HeaderProtectionKey`, and `RandomTrailers` must match identically on both ends.
   - **Outdated client app**: Legacy AmneziaWG 1.0/2.0 apps do not support AWG 3.1 parameters (`HeaderProtectionKey`, `RandomTrailers`, `ContentPaddingAddition`, or ranged `PersistentKeepalive`). Upgrade to an official **AmneziaWG 3.1**-capable client, or temporarily disable 3.1-only options to test compatibility.
3. **Dynamic DNS (DDNS) endpoint changed**: Run `configctl amneziawg renew` via SSH, or schedule `Renew DNS for AmneziaWG on stale connections` under **System -> Settings -> Cron**.

### Q3: Handshake succeeds (Status is Online), but the client has no internet or LAN access?
1. **Missing tunnel group firewall rule**: Go to **Firewall -> Rules -> AmneziaWG (Group)** and ensure a Pass rule allows inbound tunnel traffic.
2. **Missing Outbound NAT**: OPNsense automatic Outbound NAT does not automatically cover newly created `awg0` tunnel subnets (e.g. `10.10.10.0/24`). Go to **Firewall -> NAT -> Outbound**, switch to **Hybrid** or **Manual** mode, and add a rule with Interface `WAN`, Source = your tunnel subnet (`10.10.10.0/24`), Translation = `Interface address`.
3. **Unreachable DNS**: If clients use the OPNsense tunnel IP as DNS, verify Unbound DNS listens on that interface and permits the subnet in its ACLs, or test with a public DNS (e.g. `1.1.1.1` / `8.8.8.8`).

### Q4: Tunnel is up, but websites hang, SSH stalls, or large packets drop?
- **Cause**: AmneziaWG 3.1 adds prefix padding (`S1~S4`), random content padding (`ContentPaddingAddition`), and random trailers (`RandomTrailers`). Over PPPoE (MTU 1492) or restricted links, leaving MTU at `1420` causes IP fragmentation or PMTU blackholing.
- **Solution**: Set **MTU = `1280`** on both the OPNsense instance and the client config (automatically populated by the Magic Wand button).

### Q5: Web UI rejects saving an instance with a validation error?
The plugin enforces strict pre-flight validation to prevent broken daemon states:
- **`S1~S4 must be at least 12 bytes when Header Protection Key is enabled`**: ChaCha20 Header Protection uses the first 12 bytes of `S1~S4` as its nonce; set all of `S1~S4 >= 12` (identical values like `24~64` are recommended with `RandomTrailers`).
- **`Private/Public key must be a valid 32-byte Base64-encoded key`**: The pasted key is truncated or contains invalid characters; verify the full 44-char Base64 key or regenerate with the Gear button.
- **`S1, S2, S3, and S4 must be identical when Random Trailers is enabled with ranged H1-H3 headers`**: When `RandomTrailers = on` and `H1~H3` are ranges, mismatched `S1~S4` values can cause `amneziawg-go` to misclassify encrypted transport packets as handshake messages and drop them. Set `S1=S2=S3=S4` (or keep `H1~H4` at `1, 2, 3, 4` with Header Protection).
- **`RejectAfterTime lower bound must exceed RekeyAfterTime upper bound + KeepaliveTimeout + RekeyTimeout`**: Prevents session keys from expiring and dropping traffic before rekeying completes.
- **Pasting legacy configs with `<c>` tag**: `<c>` is an experimental Linux-only tag unsupported by official desktop/mobile clients; remove `<c>` or click the Magic Wand button to generate a universal `I1` (`<b>`, `<t>`, `<r>`).

### Q6: How do I enable verbose debug logging to diagnose handshakes or UAPI sync?
1. Check **Debug Log** in the instance edit dialog, click **Save**, then click **Apply** (the plugin automatically restarts `amneziawg-go` with `LOG_LEVEL=verbose`).
2. Inspect **VPN -> AmneziaWG -> Log File** for live handshake and packet diagnostics. Disable **Debug Log** once troubleshooting is complete.
3. To inspect live in-memory UAPI parameters via SSH:
   ```sh
   configctl amneziawg showconf
   ```

### Q7: Why does the Magic Wand only generate `I1` and leave `I2`–`I5` empty?
- **Design**: `I1` sends a realistic QUIC v1 Initial signature packet right before the handshake so DPI classifiers identify the flow as normal HTTP/3 / QUIC traffic. Combined with `Jc` junk packets, `HeaderProtectionKey`, `ContentPaddingAddition`, and `RandomTrailers`, a single `I1` is already optimal for almost all networks.
- **Why `I2`–`I5` stay empty by default**: `I2`–`I5` are optional extra pre-handshake packets for specialized multi-packet protocol mimicry. Leaving them empty avoids unnecessary handshake latency and extra UDP burst overhead. Advanced users can still populate `I2`–`I5` manually if required by a specific ISP/DPI environment.

### Q8: Why are `H1~H4` recommended to stay at `1, 2, 3, 4` when Header Protection is enabled?
- **Principle**: With `HeaderProtectionKey` enabled, AWG 3.1 encrypts the entire header (including message types) with ChaCha20 into high-entropy ciphertext. Network sniffers never see plaintext `1/2/3/4`, while keeping `1, 2, 3, 4` yields optimal decryption performance and zero range-overlap risk.

### Q9: OPNsense upgrades & `(misconfigured)` warning in Firmware -> Plugins?
- **OPNsense upgrades**: Because `amneziawg-go` is a static userspace binary, it has no kernel ABI (KBI) coupling and will not cause kernel panics across OPNsense major upgrades (e.g. `26.7` → `27.1`). Simply verify `/usr/local/bin/amneziawg-go` remains in place.
- **`(misconfigured)` warning**: The `.pkg` post-install script registers the plugin automatically. If files were copied manually and the warning appears, run `/usr/local/opnsense/scripts/firmware/register.php install os-amneziawg` once via SSH.

---

## 📄 License

Released under the **BSD-2-Clause** license. Issues and Pull Requests are welcome.
For detailed internal architecture and extension guidelines, refer to [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md).
