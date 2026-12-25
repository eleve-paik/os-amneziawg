#!/usr/local/bin/python3

"""
    Copyright (c) 2026 AmneziaWG Contributors
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.
"""
import glob
import html
import ipaddress
import os
import re
import socket
import subprocess
import sys

try:
    import ujson
except ImportError:
    import json as ujson

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from awg_common import (  # noqa: E402
    BIN_PATH,
    CONF_DIR,
    SOCKET_DIR,
    ZERO_KEY_HEX,
    b64_to_hex,
    hex_to_b64,
    normalize_bool,
    normalize_cidr,
    normalize_range,
    uapi_is_ok,
    uapi_request,
)

AWG31_REQUIRED_BINARY_MARKERS = (
    b'header_protection_key',
    b'random_trailers',
    b'disable_cookies',
)
UNSUPPORTED_CPS_C_TAG_RE = re.compile(r'<c(?:\s+[^>]*)?>')

# Explicit device-level defaults so cleared fields reset cleanly in amneziawg-go.
DEVICE_DEFAULTS = (
    ('listen_port', '0'),
    ('fwmark', '0'),
    ('jc', '0'),
    ('jmin', '0'),
    ('jmax', '0'),
    ('s1', '0'),
    ('s2', '0'),
    ('s3', '0'),
    ('s4', '0'),
    ('h1', '1'),
    ('h2', '2'),
    ('h3', '3'),
    ('h4', '4'),
    ('i1', ''),
    ('i2', ''),
    ('i3', ''),
    ('i4', ''),
    ('i5', ''),
    ('header_protection_key', ZERO_KEY_HEX),
    ('content_padding_addition', '0'),
    ('rekey_after_time', '0'),
    ('rekey_timeout', '0'),
    ('reject_after_time', '0'),
    ('keepalive_timeout', '0'),
    ('max_handshake_attempts', '0'),
    ('random_trailers', 'false'),
    ('disable_cookies', 'false'),
)

RANGE_DEVICE_KEYS = frozenset({
    'h1', 'h2', 'h3', 'h4',
    'content_padding_addition',
    'rekey_after_time', 'rekey_timeout', 'reject_after_time',
    'keepalive_timeout', 'max_handshake_attempts',
})

INTERFACE_INT_KEYS = {
    'listenport': 'listen_port',
    'fwmark': 'fwmark',
    'jc': 'jc',
    'jmin': 'jmin',
    'jmax': 'jmax',
    's1': 's1',
    's2': 's2',
    's3': 's3',
    's4': 's4',
}

INTERFACE_STR_KEYS = {
    'h1': 'h1',
    'h2': 'h2',
    'h3': 'h3',
    'h4': 'h4',
    'i1': 'i1',
    'i2': 'i2',
    'i3': 'i3',
    'i4': 'i4',
    'i5': 'i5',
    'contentpaddingaddition': 'content_padding_addition',
    'rekeyaftertime': 'rekey_after_time',
    'rekeytimeout': 'rekey_timeout',
    'rejectaftertime': 'reject_after_time',
    'keepalivetimeout': 'keepalive_timeout',
    'maxhandshakeattempts': 'max_handshake_attempts',
}

INTERFACE_BOOL_KEYS = {
    'randomtrailers': 'random_trailers',
    'disablecookies': 'disable_cookies',
}


def validate_conf_path(conf_path):
    """Strictly contain configuration file reads inside CONF_DIR (*.conf)."""
    real_conf = os.path.realpath(conf_path)
    real_dir = os.path.realpath(CONF_DIR)
    if not (real_conf.startswith(real_dir + os.sep) and real_conf.endswith('.conf')):
        raise ValueError(f"Configuration path outside allowed directory {CONF_DIR}: {conf_path}")
    return real_conf


def resolve_endpoint(ep):
    ep = ep.strip()
    if not ep:
        return None
    if ep.startswith('['):
        if ']:' not in ep:
            return None
        host, port = ep[1:].split(']:', 1)
    elif ep.count(':') == 1:
        host, port = ep.rsplit(':', 1)
    elif ep.count(':') > 1:
        # Fallback for unbracketed IPv6:port strings (e.g. 2001:db8::1:51820)
        host_candidate, port_candidate = ep.rsplit(':', 1)
        try:
            ip_obj = ipaddress.ip_address(host_candidate)
            if ip_obj.version != 6:
                return None
        except ValueError:
            return None
        host, port = host_candidate, port_candidate
    else:
        return None

    try:
        port_num = int(port)
        if port_num < 1 or port_num > 65535:
            return None
    except ValueError:
        return None

    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.version == 6:
            return f"[{ip_obj}]:{port_num}"
        return f"{ip_obj}:{port_num}"
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, port_num, socket.AF_UNSPEC, socket.SOCK_DGRAM)
        if infos:
            family, _, _, _, sockaddr = infos[0]
            ip = sockaddr[0]
            if family == socket.AF_INET6:
                return f"[{ip}]:{port_num}"
            return f"{ip}:{port_num}"
    except Exception as exc:
        sys.stderr.write(f"awg_uapi warning: unable to resolve endpoint {ep}: {exc}\n")
    return None


def parse_conf_file(conf_path, resolve_endpoints=True):
    """Parse an awgX.conf INI file into normalized device & peer structures."""
    private_key_hex = None
    device_kv = dict(DEVICE_DEFAULTS)
    listen_port_explicit = False
    peer_blocks = []
    current_section = None
    current_peer = []

    with open(conf_path, 'r', encoding='utf-8') as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            lower_line = line.lower()
            if lower_line in ('[interface]', '[device]'):
                if current_section == 'peer' and current_peer:
                    peer_blocks.append(current_peer)
                    current_peer = []
                current_section = 'interface'
                continue
            elif lower_line == '[peer]':
                if current_section == 'peer' and current_peer:
                    peer_blocks.append(current_peer)
                current_peer = []
                current_section = 'peer'
                continue

            if '=' not in line:
                continue
            k, v = line.split('=', 1)
            k_norm = k.strip().lower().replace('_', '')
            v_norm = v.strip()
            if not v_norm:
                continue

            if current_section == 'interface':
                if k_norm == 'privatekey':
                    private_key_hex = b64_to_hex(v_norm)
                elif k_norm == 'headerprotectionkey':
                    device_kv['header_protection_key'] = b64_to_hex(v_norm)
                elif k_norm in INTERFACE_INT_KEYS:
                    uapi_key = INTERFACE_INT_KEYS[k_norm]
                    device_kv[uapi_key] = str(int(v_norm)) if v_norm.isdigit() else v_norm
                    if uapi_key == 'listen_port':
                        listen_port_explicit = True
                elif k_norm in INTERFACE_STR_KEYS:
                    uapi_key = INTERFACE_STR_KEYS[k_norm]
                    if k_norm in ('i1', 'i2', 'i3', 'i4', 'i5'):
                        v_norm = html.unescape(v_norm).strip()
                        if UNSUPPORTED_CPS_C_TAG_RE.search(v_norm):
                            raise ValueError(
                                f"Unsupported CPS tag <c> in {uapi_key.upper()}: "
                                "remove <c> to stay compatible with amneziawg-go"
                            )
                    elif uapi_key in RANGE_DEVICE_KEYS:
                        v_norm = normalize_range(v_norm)
                    device_kv[uapi_key] = v_norm
                elif k_norm in INTERFACE_BOOL_KEYS:
                    device_kv[INTERFACE_BOOL_KEYS[k_norm]] = normalize_bool(v_norm)
            elif current_section == 'peer':
                current_peer.append((k_norm, v_norm))

    if current_section == 'peer' and current_peer:
        peer_blocks.append(current_peer)

    peers = {}
    for peer_kvs in peer_blocks:
        pubkey_hex = None
        psk_hex = ZERO_KEY_HEX
        raw_endpoint = None
        endpoint = None
        keepalive = '0'
        allowed_ips = []
        for k_norm, v_norm in peer_kvs:
            if k_norm == 'publickey':
                pubkey_hex = b64_to_hex(v_norm)
            elif k_norm == 'presharedkey':
                psk_hex = b64_to_hex(v_norm)
            elif k_norm == 'endpoint':
                raw_endpoint = v_norm
                if resolve_endpoints:
                    resolved = resolve_endpoint(v_norm)
                    if resolved:
                        endpoint = resolved
            elif k_norm in ('allowedips', 'allowedip'):
                for cidr in v_norm.split(','):
                    cidr = cidr.strip()
                    if cidr:
                        allowed_ips.append(normalize_cidr(cidr))
            elif k_norm in ('persistentkeepalive', 'persistentkeepaliveinterval'):
                keepalive = normalize_range(v_norm)

        if pubkey_hex:
            peers[pubkey_hex] = {
                'preshared_key': psk_hex,
                'raw_endpoint': raw_endpoint,
                'endpoint': endpoint,
                'persistent_keepalive_interval': keepalive,
                'allowed_ips': list(dict.fromkeys(allowed_ips)),
            }

    return {
        'private_key': private_key_hex,
        'device': device_kv,
        'listen_port_explicit': listen_port_explicit,
        'peers': peers,
    }


def parse_uapi_get(raw_text):
    """Parse UAPI `get=1` output into the same normalized schema as parse_conf_file()."""
    private_key_hex = ZERO_KEY_HEX
    device_kv = dict(DEVICE_DEFAULTS)
    peers = {}
    cur_pk = None

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('errno=') or '=' not in line:
            continue
        k, v = line.split('=', 1)
        if k == 'public_key':
            cur_pk = v.strip().lower()
            peers[cur_pk] = {
                'preshared_key': ZERO_KEY_HEX,
                'endpoint': None,
                'persistent_keepalive_interval': '0',
                'allowed_ips': [],
            }
            continue

        if cur_pk is None:
            if k == 'private_key':
                private_key_hex = v.strip().lower()
            elif k in ('random_trailers', 'disable_cookies'):
                device_kv[k] = normalize_bool(v)
            elif k in RANGE_DEVICE_KEYS:
                device_kv[k] = normalize_range(v)
            elif k in device_kv:
                device_kv[k] = v.strip()
        else:
            p = peers[cur_pk]
            if k == 'preshared_key':
                p['preshared_key'] = v.strip().lower()
            elif k == 'endpoint':
                p['endpoint'] = v.strip()
            elif k == 'persistent_keepalive_interval':
                p['persistent_keepalive_interval'] = normalize_range(v)
            elif k == 'allowed_ip':
                p['allowed_ips'].append(normalize_cidr(v))

    return {
        'private_key': private_key_hex,
        'device': device_kv,
        'peers': peers,
    }


def build_diff_uapi(desired, current):
    """
    Build a minimal, non-disruptive UAPI `set=1` payload transforming `current` -> `desired`.
    - Never emits `replace_peers=true`, preserving active peer sessions, roaming endpoints & stats.
    - Never touches `listen_port` when unchanged or omitted, avoiding unnecessary UDP socket rebinds.
    - Returns None when running state already matches desired configuration.
    """
    uapi_lines = ['set=1']

    des_priv = desired['private_key']
    cur_priv = current['private_key']
    if des_priv is not None and des_priv != cur_priv:
        uapi_lines.append(f"private_key={des_priv}")

    des_dev = desired['device']
    cur_dev = current['device']
    listen_explicit = desired.get('listen_port_explicit', False)

    for key, _ in DEVICE_DEFAULTS:
        if key == 'listen_port':
            # Mirror wireguard-tools `wg syncconf`: keep existing port if ListenPort omitted,
            # and only rebind when an explicit port differs from the currently bound port.
            if listen_explicit and des_dev[key] != cur_dev[key]:
                uapi_lines.append(f"listen_port={des_dev[key]}")
            continue
        if des_dev[key] != cur_dev[key]:
            uapi_lines.append(f"{key}={des_dev[key]}")

    des_peers = desired['peers']
    cur_peers = current['peers']

    # 1. Remove peers that are no longer present in configuration
    for pk in cur_peers:
        if pk not in des_peers:
            uapi_lines.append(f"public_key={pk}")
            uapi_lines.append("remove=true")

    # 2. Add new peers or minimally update changed existing peers
    for pk, dp in des_peers.items():
        if pk not in cur_peers:
            uapi_lines.append(f"public_key={pk}")
            if dp['preshared_key'] != ZERO_KEY_HEX:
                uapi_lines.append(f"preshared_key={dp['preshared_key']}")
            if dp['endpoint']:
                uapi_lines.append(f"endpoint={dp['endpoint']}")
            if dp['persistent_keepalive_interval'] != '0':
                uapi_lines.append(f"persistent_keepalive_interval={dp['persistent_keepalive_interval']}")
            uapi_lines.append("replace_allowed_ips=true")
            for cidr in dp['allowed_ips']:
                uapi_lines.append(f"allowed_ip={cidr}")
        else:
            cp = cur_peers[pk]
            peer_updates = []
            if dp['preshared_key'] != cp['preshared_key']:
                peer_updates.append(f"preshared_key={dp['preshared_key']}")
            if dp['endpoint'] and dp['endpoint'] != cp['endpoint']:
                peer_updates.append(f"endpoint={dp['endpoint']}")
            if dp['persistent_keepalive_interval'] != cp['persistent_keepalive_interval']:
                peer_updates.append(f"persistent_keepalive_interval={dp['persistent_keepalive_interval']}")
            if set(dp['allowed_ips']) != set(cp['allowed_ips']):
                peer_updates.append("replace_allowed_ips=true")
                for cidr in dp['allowed_ips']:
                    peer_updates.append(f"allowed_ip={cidr}")
            if peer_updates:
                uapi_lines.append(f"public_key={pk}")
                uapi_lines.extend(peer_updates)

    if len(uapi_lines) == 1:
        return None
    return '\n'.join(uapi_lines) + '\n\n'


def check_binary_health(bin_path=BIN_PATH):
    """
    Pre-flight check verifying the userspace amneziawg-go binary exists, is executable
    on the host architecture, and contains AmneziaWG 3.1 UAPI support.
    """
    result = {
        'status': 'ok',
        'binary': bin_path,
        'version': '',
        'awg31_capable': False,
        'message': '',
    }
    if not os.path.isfile(bin_path):
        result['status'] = 'missing'
        result['message'] = (
            f"Binary not found at {bin_path}. Download or compile the FreeBSD amneziawg-go "
            "binary and install it with chmod 0755."
        )
        return result

    if not os.access(bin_path, os.X_OK):
        result['status'] = 'not_executable'
        result['message'] = (
            f"Binary at {bin_path} is not executable. Run: chmod 0755 {bin_path}"
        )
        return result

    try:
        sp = subprocess.run([bin_path, '--version'], capture_output=True, text=True, timeout=3.0)
    except OSError as exc:
        result['status'] = 'incompatible'
        result['message'] = (
            f"Failed to execute {bin_path} ({exc}). Verify the binary matches this "
            "OPNsense FreeBSD CPU architecture (amd64 vs arm64)."
        )
        return result
    except subprocess.TimeoutExpired:
        result['status'] = 'incompatible'
        result['message'] = f"Executing {bin_path} --version timed out."
        return result

    out = (sp.stdout or sp.stderr or '').strip()
    first_line = out.splitlines()[0].strip() if out else ''
    if sp.returncode != 0 or 'amneziawg-go' not in out.lower():
        result['status'] = 'incompatible'
        result['version'] = first_line
        result['message'] = (
            f"Unexpected output from {bin_path} --version (exit {sp.returncode}). "
            "Ensure a valid AmneziaWG 3.1 amneziawg-go binary is installed."
        )
        return result

    result['version'] = first_line
    try:
        with open(bin_path, 'rb') as fh:
            raw_bin = fh.read()
        awg31_ok = all(marker in raw_bin for marker in AWG31_REQUIRED_BINARY_MARKERS)
    except OSError:
        awg31_ok = False

    result['awg31_capable'] = awg31_ok
    if not awg31_ok:
        result['status'] = 'outdated'
        result['message'] = (
            f"Binary at {bin_path} ({first_line}) lacks AmneziaWG 3.1 UAPI support "
            "(missing header_protection_key / random_trailers / disable_cookies). "
            "Upgrade to amneziawg-go v3.1+."
        )
    return result


def cmd_health(bin_path=BIN_PATH):
    print(ujson.dumps(check_binary_health(bin_path)))
    return 0


def cmd_syncconf(ifname, conf_path):
    safe_path = validate_conf_path(conf_path)
    desired = parse_conf_file(safe_path)
    raw_current = uapi_request(ifname, 'get=1\n\n')
    if not uapi_is_ok(raw_current):
        sys.stderr.write(f"UAPI get error on {ifname}: {raw_current}\n")
        return 1
    current = parse_uapi_get(raw_current)
    payload = build_diff_uapi(desired, current)
    if payload is None:
        return 0
    resp = uapi_request(ifname, payload)
    if not uapi_is_ok(resp):
        sys.stderr.write(f"UAPI syncconf error on {ifname}: {resp}\n")
        return 1
    return 0


def cmd_set_peer(args):
    if len(args) < 3 or args[1] != 'peer':
        sys.stderr.write("Usage: awg_uapi.py set <ifname> peer <pubkey> [endpoint <ep>] [allowed-ips <ips>]\n")
        return 1
    ifname = args[0]
    pubkey_hex = b64_to_hex(args[2])
    uapi_lines = ['set=1', f"public_key={pubkey_hex}"]

    idx = 3
    while idx < len(args):
        key = args[idx]
        if key == 'endpoint' and idx + 1 < len(args):
            resolved = resolve_endpoint(args[idx + 1])
            if resolved:
                uapi_lines.append(f"endpoint={resolved}")
            idx += 2
        elif key == 'allowed-ips' and idx + 1 < len(args):
            uapi_lines.append('replace_allowed_ips=true')
            for cidr in args[idx + 1].split(','):
                cidr = cidr.strip()
                if cidr:
                    uapi_lines.append(f"allowed_ip={cidr}")
            idx += 2
        else:
            idx += 1

    if len(uapi_lines) == 2:
        return 0
    resp = uapi_request(ifname, '\n'.join(uapi_lines) + '\n\n')
    return 0 if uapi_is_ok(resp) else 1


def list_interfaces(target='all'):
    if target and target != 'all':
        return [target]
    socks = sorted(glob.glob(os.path.join(SOCKET_DIR, '*.sock')))
    return [os.path.basename(p)[:-5] for p in socks]


def cmd_showconf(target='all'):
    for ifname in list_interfaces(target):
        try:
            raw = uapi_request(ifname, 'get=1\n\n')
        except Exception as exc:
            sys.stderr.write(f"awg_uapi warning: failed to query {ifname}: {exc}\n")
            continue
        print(f"interface: {ifname}")
        for line in raw.splitlines():
            if not line or line.startswith('errno='):
                continue
            if '=' in line:
                k, v = line.split('=', 1)
                if k in ('private_key', 'preshared_key', 'header_protection_key'):
                    continue
                if k == 'public_key':
                    print(f"  peer: {hex_to_b64(v)}")
                else:
                    print(f"    {k}: {v}")
    return 0


def cmd_showhandshake(target='all'):
    for ifname in list_interfaces(target):
        try:
            raw = uapi_request(ifname, 'get=1\n\n')
        except Exception as exc:
            sys.stderr.write(f"awg_uapi warning: failed to query {ifname}: {exc}\n")
            continue
        cur_peer = None
        for line in raw.splitlines():
            if '=' not in line:
                continue
            k, v = line.split('=', 1)
            if k == 'public_key':
                cur_peer = hex_to_b64(v)
            elif k == 'last_handshake_time_sec' and cur_peer:
                print(f"{ifname}\t{cur_peer}\t{v}")
    return 0


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: awg_uapi.py [syncconf|set|showconf|showhandshake|health] ...\n")
        sys.exit(1)

    subcmd = sys.argv[1]
    try:
        if subcmd == 'syncconf' and len(sys.argv) >= 4:
            sys.exit(cmd_syncconf(sys.argv[2], sys.argv[3]))
        elif subcmd == 'set' and len(sys.argv) >= 5:
            sys.exit(cmd_set_peer(sys.argv[2:]))
        elif subcmd == 'showconf':
            target = sys.argv[2] if len(sys.argv) > 2 else 'all'
            sys.exit(cmd_showconf(target))
        elif subcmd == 'showhandshake':
            target = sys.argv[2] if len(sys.argv) > 2 else 'all'
            sys.exit(cmd_showhandshake(target))
        elif subcmd == 'health':
            sys.exit(cmd_health())
        else:
            sys.stderr.write(f"Unknown or incomplete command: {subcmd}\n")
            sys.exit(1)
    except Exception as exc:
        sys.stderr.write(f"awg_uapi error: {exc}\n")
        sys.exit(1)


if __name__ == '__main__':
    main()
