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
import subprocess
import time

UAPI_SCRIPT = '/usr/local/opnsense/scripts/amneziawg/awg_uapi.py'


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
    val = val.strip()
    if '-' in val:
        parts = val.split('-', 1)
        if parts[1].isdigit():
            return int(parts[1])
    elif val.isdigit():
        return int(val)
    return default_val


def main():
    sp = subprocess.run([UAPI_SCRIPT, 'showhandshake', 'all'], capture_output=True, text=True)
    ts_now = time.time()
    handshakes = {}
    for line in sp.stdout.split('\n'):
        parts = line.split()
        if len(parts) == 3 and parts[2].isdigit():
            handshakes["%s-%s" % (parts[0], parts[1])] = ts_now - int(parts[2])

    for filename in glob.glob('/usr/local/etc/amneziawg/*.conf'):
        this_peer = {}
        ifname = os.path.basename(filename).split('.')[0]
        stale_threshold = 135
        with open(filename, 'r', encoding='utf-8') as fhandle:
            for line in fhandle:
                stripped = line.strip()
                if stripped.startswith('RekeyAfterTime'):
                    rekey_hi = parse_range_hi(stripped.split('=', 1)[1], 120)
                    stale_threshold = max(135, rekey_hi + 15)
                elif stripped.startswith('[Peer]'):
                    this_peer = {'ifname': ifname}
                elif stripped.startswith('PublicKey'):
                    this_peer['PublicKey'] = stripped.split('=', 1)[1].strip()
                elif stripped.startswith('Endpoint'):
                    this_peer['Endpoint'] = stripped.split('=', 1)[1].strip()
                elif stripped.startswith('AllowedIPs'):
                    this_peer['AllowedIPs'] = stripped.split('=', 1)[1].strip()

                if 'Endpoint' in this_peer and 'PublicKey' in this_peer and 'AllowedIPs' in this_peer:
                    if is_hostname_endpoint(this_peer['Endpoint']):
                        peer_key = "%(ifname)s-%(PublicKey)s" % this_peer
                        if handshakes.get(peer_key, stale_threshold + 1) > stale_threshold:
                            subprocess.run(
                                [
                                    UAPI_SCRIPT,
                                    'set',
                                    ifname,
                                    'peer',
                                    this_peer['PublicKey'],
                                    'endpoint',
                                    this_peer['Endpoint'],
                                ],
                                capture_output=True,
                                text=True,
                            )
                    this_peer = {}


if __name__ == '__main__':
    main()
