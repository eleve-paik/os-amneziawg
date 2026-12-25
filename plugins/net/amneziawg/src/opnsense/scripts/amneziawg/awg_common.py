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
import base64
import binascii
import ipaddress
import os
import re
import socket

SOCKET_DIR = '/var/run/amneziawg'
CONF_DIR = '/usr/local/etc/amneziawg'
BIN_PATH = '/usr/local/bin/amneziawg-go'
VALID_IFNAME_RE = re.compile(r'^awg[0-9]{1,4}$')
ZERO_KEY_HEX = '0' * 64


def b64_to_hex(val):
    val = val.strip()
    if len(val) == 64:
        try:
            bytes.fromhex(val)
            return val.lower()
        except ValueError:
            pass
    raw = base64.b64decode(val)
    if len(raw) != 32:
        raise ValueError(f"Invalid 32-byte key length: {len(raw)}")
    return binascii.hexlify(raw).decode('ascii')


def hex_to_b64(val):
    val = val.strip()
    try:
        raw = binascii.unhexlify(val)
        return base64.b64encode(raw).decode('ascii')
    except Exception:
        return val


def normalize_bool(val):
    v = str(val).strip().lower()
    return 'true' if v in ('1', 'true', 'on', 'yes') else 'false'


def normalize_range(val):
    """Normalize a uint range string ('5-5' -> '5', '0-0' -> '0', ' 16-96 ' -> '16-96')."""
    s = str(val).strip()
    if not s:
        return '0'
    if '-' in s:
        parts = s.split('-', 1)
        if parts[0].isdigit() and parts[1].isdigit():
            lo, hi = int(parts[0]), int(parts[1])
            return str(lo) if lo == hi else f"{lo}-{hi}"
    elif s.isdigit():
        return str(int(s))
    return s


def normalize_cidr(cidr):
    """Canonicalize CIDR prefix so '10.0.0.1/24' and '10.0.0.0/24' compare equal."""
    s = cidr.strip()
    try:
        return str(ipaddress.ip_network(s, strict=False))
    except ValueError:
        return s


def uapi_is_ok(resp):
    return any(line.strip() == 'errno=0' for line in resp.splitlines())


def uapi_request(ifname, payload, timeout=5.0):
    if not VALID_IFNAME_RE.match(ifname):
        raise ValueError(f"Invalid AmneziaWG interface name: {ifname}")
    sock_path = os.path.join(SOCKET_DIR, f"{ifname}.sock")
    if not os.path.exists(sock_path):
        raise FileNotFoundError(f"UAPI socket not found: {sock_path}")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        s.sendall(payload.encode('utf-8'))
        chunks = []
        while True:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data.decode('utf-8', errors='replace'))
            if ''.join(chunks).endswith('\n\n'):
                break
        return ''.join(chunks)


def x25519_base(scalar_bytes):
    """RFC 7748 pure-Python X25519 public key derivation from 32-byte private key."""
    P = (1 << 255) - 19
    A24 = 121665
    k = bytearray(scalar_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    scalar = int.from_bytes(k, 'little')
    x_1 = 9
    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (scalar >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        A = (x_2 + z_2) % P
        AA = (A * A) % P
        B = (x_2 - z_2) % P
        BB = (B * B) % P
        E = (AA - BB) % P
        C = (x_3 + z_3) % P
        D = (x_3 - z_3) % P
        DA = (D * A) % P
        CB = (C * B) % P
        x_3 = pow(DA + CB, 2, P)
        z_3 = (x_1 * pow(DA - CB, 2, P)) % P
        x_2 = (AA * BB) % P
        z_2 = (E * (AA + A24 * E)) % P
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, P - 2, P)) % P
    return res.to_bytes(32, 'little')


def x25519_public_from_private_bytes(raw_priv):
    """Derive 32-byte X25519 public key in-process (OpenSSL via cryptography if available, else pure-Python RFC 7748)."""
    if len(raw_priv) != 32:
        raise ValueError(f"Invalid 32-byte private key length: {len(raw_priv)}")
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        return X25519PrivateKey.from_private_bytes(bytes(raw_priv)).public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
    except Exception:
        return x25519_base(raw_priv)


def derive_pubkey_from_priv_hex(priv_hex):
    try:
        raw_priv = binascii.unhexlify(priv_hex.strip())
        return base64.b64encode(x25519_public_from_private_bytes(raw_priv)).decode('ascii')
    except Exception:
        return ''
