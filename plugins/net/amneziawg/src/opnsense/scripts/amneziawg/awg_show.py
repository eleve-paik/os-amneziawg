#!/usr/local/bin/python3

"""
    Copyright (c) 2023 Ad Schellevis <ad@opnsense.org>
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
import os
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
    SOCKET_DIR,
    derive_pubkey_from_priv_hex,
    hex_to_b64,
    uapi_request,
)


def parse_interface_uapi(ifname, raw_text, if_status):
    records = []
    iface_rec = {
        'if': ifname,
        'type': 'interface',
        'public-key': '',
        'listen-port': '0',
        'fwmark': 'off',
        'endpoint': '0',
        'status': if_status,
        'obfuscation': 'off',
    }
    obf_flags = []
    current_peer = None

    for line in raw_text.splitlines():
        if not line or line.startswith('errno='):
            continue
        if '=' not in line:
            continue
        k, v = line.split('=', 1)
        if k == 'public_key':
            if current_peer is not None:
                current_peer['allowed-ips'] = ','.join(current_peer.pop('_allowed_ips')) or '(none)'
                records.append(current_peer)
            current_peer = {
                'if': ifname,
                'type': 'peer',
                'public-key': hex_to_b64(v),
                'endpoint': '(none)',
                'obfuscation': '',
                '_allowed_ips': [],
                'latest-handshake': 0,
                'transfer-rx': 0,
                'transfer-tx': 0,
                'persistent-keepalive': 'off',
            }
        elif current_peer is None:
            if k == 'private_key':
                iface_rec['public-key'] = derive_pubkey_from_priv_hex(v)
            elif k == 'listen_port':
                iface_rec['listen-port'] = v
                iface_rec['endpoint'] = v
            elif k == 'fwmark':
                iface_rec['fwmark'] = v if v != '0' else 'off'
            elif k in ('jc', 's1', 's2', 's3', 's4') and v != '0':
                obf_flags.append(f"{k.upper()}={v}")
            elif k in ('i1', 'i2', 'i3', 'i4', 'i5') and v:
                obf_flags.append(f"{k.upper()}=on")
            elif k == 'header_protection_key' and v.strip('0'):
                obf_flags.append('HPK=on')
            elif k == 'content_padding_addition' and v != '0':
                obf_flags.append(f"CPA={v}")
            elif k == 'random_trailers' and v == '1':
                obf_flags.append('RT=on')
            elif k == 'disable_cookies' and v == '1':
                obf_flags.append('DC=on')
        else:
            if k == 'endpoint':
                current_peer['endpoint'] = v
            elif k == 'allowed_ip':
                current_peer['_allowed_ips'].append(v)
            elif k == 'last_handshake_time_sec':
                current_peer['latest-handshake'] = int(v) if v.isdigit() else 0
            elif k == 'rx_bytes':
                current_peer['transfer-rx'] = int(v) if v.isdigit() else 0
            elif k == 'tx_bytes':
                current_peer['transfer-tx'] = int(v) if v.isdigit() else 0
            elif k == 'persistent_keepalive_interval':
                current_peer['persistent-keepalive'] = v if v != '0' else 'off'

    if current_peer is not None:
        current_peer['allowed-ips'] = ','.join(current_peer.pop('_allowed_ips')) or '(none)'
        records.append(current_peer)

    if obf_flags:
        iface_rec['obfuscation'] = ' '.join(obf_flags)

    return [iface_rec] + records


def main():
    interfaces = {}
    sp_if = subprocess.run(['/sbin/ifconfig'], capture_output=True, text=True)
    for line in sp_if.stdout.split("\n"):
        if not line.startswith('\t') and line.find('<') > -1:
            ifname = line.split(':')[0]
            flags = line.split('<')[1].split('>')[0].split(',')
            interfaces[ifname] = 'up' if 'UP' in flags else 'down'

    result = {'records': [], 'status': 'ok'}
    for sock_path in sorted(glob.glob(os.path.join(SOCKET_DIR, '*.sock'))):
        ifname = os.path.basename(sock_path)[:-5]
        try:
            raw = uapi_request(ifname, 'get=1\n\n', timeout=3.0)
            if_status = interfaces.get(ifname, 'down')
            result['records'].extend(parse_interface_uapi(ifname, raw, if_status))
        except Exception as exc:
            sys.stderr.write(f"awg_show warning: failed to query {ifname}: {exc}\n")
            continue

    print(ujson.dumps(result))


if __name__ == '__main__':
    main()
