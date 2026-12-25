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
import ipaddress
import os
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from awg_common import CONF_DIR, uapi_is_ok, uapi_request  # noqa: E402
from awg_uapi import list_interfaces, parse_conf_file, resolve_endpoint  # noqa: E402


def is_hostname_endpoint(ep):
    """Return True only when endpoint host is a DNS hostname rather than a static IP literal."""
    ep = ep.strip()
    if not ep:
        return False
    if ep.startswith('['):
        if ']:' not in ep:
            return False
        host = ep[1:].split(']:', 1)[0]
    elif ep.count(':') == 1:
        host = ep.rsplit(':', 1)[0]
    elif ep.count(':') > 1:
        host = ep.rsplit(':', 1)[0]
    else:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def parse_range_hi(val, default_val):
    val = str(val).strip()
    if not val or val == '0':
        return default_val
    if '-' in val:
        parts = val.split('-', 1)
        if parts[1].isdigit() and int(parts[1]) > 0:
            return int(parts[1])
    elif val.isdigit() and int(val) > 0:
        return int(val)
    return default_val


def collect_handshake_ages(now_ts=None):
    """Query all running UAPI sockets in-process and return {(ifname, pubkey_hex): age_seconds}."""
    ts_now = time.time() if now_ts is None else now_ts
    ages = {}
    for ifname in list_interfaces('all'):
        try:
            raw = uapi_request(ifname, 'get=1\n\n', timeout=3.0)
        except Exception as exc:
            sys.stderr.write(f"reresolve-dns warning: failed to query {ifname}: {exc}\n")
            continue
        cur_peer = None
        for line in raw.splitlines():
            if '=' not in line:
                continue
            k, v = line.split('=', 1)
            if k == 'public_key':
                cur_peer = v.strip().lower()
            elif k == 'last_handshake_time_sec' and cur_peer and v.strip().isdigit():
                ages[(ifname, cur_peer)] = ts_now - int(v.strip())
    return ages


def compute_stale_threshold(device_kv):
    rekey_hi = parse_range_hi(device_kv.get('rekey_after_time', ''), 120)
    keepalive_hi = parse_range_hi(device_kv.get('keepalive_timeout', ''), 10)
    rekey_timeout_hi = parse_range_hi(device_kv.get('rekey_timeout', ''), 5)
    return max(135, rekey_hi + keepalive_hi + rekey_timeout_hi)


def main():
    handshakes = collect_handshake_ages()

    for filename in sorted(glob.glob(os.path.join(CONF_DIR, '*.conf'))):
        ifname = os.path.basename(filename).split('.')[0]
        try:
            parsed = parse_conf_file(filename, resolve_endpoints=False)
        except Exception as exc:
            sys.stderr.write(f"reresolve-dns warning: failed to parse {filename}: {exc}\n")
            continue

        stale_threshold = compute_stale_threshold(parsed['device'])
        for pk_hex, peer in parsed['peers'].items():
            raw_ep = peer.get('raw_endpoint') or ''
            if not raw_ep or not is_hostname_endpoint(raw_ep):
                continue
            age = handshakes.get((ifname, pk_hex), stale_threshold + 1)
            if age <= stale_threshold:
                continue
            resolved = resolve_endpoint(raw_ep)
            if not resolved:
                continue
            try:
                resp = uapi_request(
                    ifname,
                    f"set=1\npublic_key={pk_hex}\nendpoint={resolved}\n\n",
                    timeout=5.0,
                )
                if not uapi_is_ok(resp):
                    sys.stderr.write(
                        f"reresolve-dns warning: UAPI set endpoint failed on {ifname}: {resp.strip()}\n"
                    )
            except Exception as exc:
                sys.stderr.write(
                    f"reresolve-dns warning: failed to update {ifname} peer endpoint: {exc}\n"
                )


if __name__ == '__main__':
    main()
