#!/usr/local/bin/python3

"""
    Copyright (c) 2023-2026 Ad Schellevis <ad@opnsense.org>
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
import base64
import os
import secrets
import subprocess
import sys

try:
    import ujson
except ImportError:
    import json as ujson

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from awg_common import wg_bin, x25519_base  # noqa: E402


def gen_random_key_b64():
    wg = wg_bin()
    if wg:
        sp = subprocess.run([wg, 'genpsk'], capture_output=True, text=True)
        if sp.returncode == 0 and sp.stdout.strip():
            return sp.stdout.strip()
    return base64.b64encode(os.urandom(32)).decode('ascii')


def keypair():
    wg = wg_bin()
    if wg:
        sp = subprocess.run([wg, 'genkey'], capture_output=True, text=True)
        if sp.returncode == 0:
            privkey = sp.stdout.strip()
            sp = subprocess.run([wg, 'pubkey'], input=privkey, capture_output=True, text=True)
            if sp.returncode == 0:
                return {'privkey': privkey, 'pubkey': sp.stdout.strip()}
    raw_priv = bytearray(os.urandom(32))
    raw_priv[0] &= 248
    raw_priv[31] &= 127
    raw_priv[31] |= 64
    priv_b64 = base64.b64encode(bytes(raw_priv)).decode('ascii')
    pub_b64 = base64.b64encode(x25519_base(raw_priv)).decode('ascii')
    return {'privkey': priv_b64, 'pubkey': pub_b64}


def gen_obfuscation():
    """
    Generate official AmneziaWG 3.1 anti-AI obfuscation parameters:
    - MTU: 1280 (official recommendation to avoid IP fragmentation with paddings/trailers)
    - Jc: 4..8, Jmin: 8, Jmax: 80
    - S1 = S2 = S3 = S4: identical random value in 24..64 (>= 12 for HeaderProtection, identical for RandomTrailers)
    - H1..H4: 1, 2, 3, 4 (official recommendation when HeaderProtectionKey is enabled)
    - I1: QUIC v1 Initial handshake CPS signature using ONLY official universal tags (b, t, r); I2..I5 empty
    - HeaderProtectionKey: 32-byte random key (Base64)
    - ContentPaddingAddition: 16-96
    - Custom timing ranges & RandomTrailers=1 & DisableCookies=1
    """
    jc = secrets.randbelow(5) + 4  # 4..8
    jmin = 8
    jmax = 80
    padding = secrets.randbelow(41) + 24  # 24..64 (all equal & >= 12)

    dcid_hex = secrets.token_hex(8)
    scid_hex = secrets.token_hex(8)
    rand_tail = secrets.randbelow(32) + 32
    i1_cps = f"<b 0xc00000000108{dcid_hex}08{scid_hex}00><t><r {rand_tail}>"

    return {
        'mtu': '1280',
        'jc': str(jc),
        'jmin': str(jmin),
        'jmax': str(jmax),
        's1': str(padding),
        's2': str(padding),
        's3': str(padding),
        's4': str(padding),
        'h1': '1',
        'h2': '2',
        'h3': '3',
        'h4': '4',
        'i1': i1_cps,
        'i2': '',
        'i3': '',
        'i4': '',
        'i5': '',
        'header_protection_key': gen_random_key_b64(),
        'content_padding_addition': '16-96',
        'rekey_after_time': '100-140',
        'rekey_timeout': '4-7',
        'reject_after_time': '170-210',
        'keepalive_timeout': '9-14',
        'max_handshake_attempts': '15-20',
        'random_trailers': '1',
        'disable_cookies': '1',
    }


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'keypair'
    if mode == 'psk':
        print(ujson.dumps({'psk': gen_random_key_b64(), 'status': 'ok'}))
    elif mode == 'hpk':
        print(ujson.dumps({'header_protection_key': gen_random_key_b64(), 'status': 'ok'}))
    elif mode == 'obfuscation':
        res = gen_obfuscation()
        res['status'] = 'ok'
        print(ujson.dumps(res))
    else:
        response = keypair()
        if not response:
            print(ujson.dumps({'status': 'failed'}))
        else:
            response['status'] = 'ok'
            print(ujson.dumps(response))


if __name__ == '__main__':
    main()
