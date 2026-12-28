#!/usr/bin/env python3
"""
Automated test suite for os-amneziawg OPNsense plugin.
Run with: python -m unittest discover -s tests -v
"""
import base64
import hashlib
import importlib.util
import io
import json
import lzma
import os
import py_compile
import re
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN_DIR = os.path.join(ROOT_DIR, 'plugins', 'net', 'amneziawg')
SRC_DIR = os.path.join(PLUGIN_DIR, 'src')
SCRIPTS_DIR = os.path.join(SRC_DIR, 'opnsense', 'scripts', 'amneziawg')

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import awg_common  # noqa: E402
import awg_show  # noqa: E402
import awg_uapi  # noqa: E402
import gen_keypair  # noqa: E402


def _load_module_by_path(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


reresolve_dns = _load_module_by_path('reresolve_dns', os.path.join(SCRIPTS_DIR, 'reresolve-dns.py'))


class TestCryptoAndKeygen(unittest.TestCase):
    def test_x25519_rfc7748_vector(self):
        alice_priv = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
        alice_pub_expected = '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'
        self.assertEqual(awg_common.x25519_base(alice_priv).hex(), alice_pub_expected)
        self.assertEqual(awg_common.x25519_public_from_private_bytes(alice_priv).hex(), alice_pub_expected)
        expected_b64 = base64.b64encode(bytes.fromhex(alice_pub_expected)).decode('ascii')
        self.assertEqual(awg_common.derive_pubkey_from_priv_hex(alice_priv.hex()), expected_b64)
        self.assertFalse(hasattr(awg_common, 'wg_bin'))

    def test_keypair_and_obfuscation_generator(self):
        kp = gen_keypair.keypair()
        self.assertEqual(len(base64.b64decode(kp['privkey'])), 32)
        self.assertEqual(len(base64.b64decode(kp['pubkey'])), 32)

        obf = gen_keypair.gen_obfuscation()
        self.assertEqual(obf['mtu'], '1280')
        self.assertEqual(obf['h1'], '1')
        self.assertEqual(obf['h2'], '2')
        self.assertEqual(obf['h3'], '3')
        self.assertEqual(obf['h4'], '4')
        self.assertEqual(obf['s1'], obf['s2'])
        self.assertEqual(obf['s2'], obf['s3'])
        self.assertEqual(obf['s3'], obf['s4'])
        self.assertGreaterEqual(int(obf['s1']), 24)
        self.assertNotIn('<c>', obf['i1'])
        self.assertEqual(obf['i2'], '')
        self.assertEqual(len(base64.b64decode(obf['header_protection_key'])), 32)
        self.assertEqual(obf['random_trailers'], '1')
        self.assertEqual(obf['disable_cookies'], '1')


class TestUapiAndDifferentialSync(unittest.TestCase):
    def _write_temp_conf(self, content):
        tf = tempfile.NamedTemporaryFile('w', suffix='.conf', delete=False, encoding='utf-8')
        tf.write(content)
        tf.close()
        self.addCleanup(lambda: os.path.exists(tf.name) and os.unlink(tf.name))
        return tf.name

    def test_resolve_endpoint(self):
        self.assertEqual(awg_uapi.resolve_endpoint('1.2.3.4:1234'), '1.2.3.4:1234')
        self.assertEqual(awg_uapi.resolve_endpoint('[2001:db8::1]:1234'), '[2001:db8::1]:1234')
        self.assertEqual(awg_uapi.resolve_endpoint('2001:db8::1:51820'), '[2001:db8::1]:51820')
        self.assertIsNone(awg_uapi.resolve_endpoint(''))
        self.assertIsNone(awg_uapi.resolve_endpoint('invalid-host'))
        self.assertIsNone(awg_uapi.resolve_endpoint('[2001:db8::1]'))
        self.assertIsNone(awg_uapi.resolve_endpoint('1.2.3.4:99999'))
        self.assertIsNone(awg_uapi.resolve_endpoint('1.2.3.4:0'))

    def test_validate_conf_path_blocks_traversal(self):
        with self.assertRaises(ValueError):
            awg_uapi.validate_conf_path('/usr/local/etc/amneziawg/../../../etc/passwd')
        with self.assertRaises(ValueError):
            awg_uapi.validate_conf_path('/tmp/evil.conf')
        with self.assertRaises(ValueError):
            awg_uapi.validate_conf_path('/usr/local/etc/amneziawg/awg0.stat')

    def test_uapi_is_ok_strict(self):
        self.assertTrue(awg_common.uapi_is_ok('errno=0\n\n'))
        self.assertFalse(awg_common.uapi_is_ok('errno=-22\n\n'))
        self.assertFalse(awg_common.uapi_is_ok('err=errno=0\nerrno=-22\n\n'))

    def test_diff_syncconf_preserves_existing_peers_and_listen_port(self):
        kp_srv = gen_keypair.keypair()
        kp_p1 = gen_keypair.keypair()
        kp_p2 = gen_keypair.keypair()
        kp_p3 = gen_keypair.keypair()
        srv_priv_hex = awg_common.b64_to_hex(kp_srv['privkey'])
        p1_hex = awg_common.b64_to_hex(kp_p1['pubkey'])
        p2_hex = awg_common.b64_to_hex(kp_p2['pubkey'])
        p3_hex = awg_common.b64_to_hex(kp_p3['pubkey'])

        # Running state: p1 (roaming mobile client with learned endpoint) and p2 (to be removed)
        running_get = f"""private_key={srv_priv_hex}
listen_port=1234
jc=5
jmin=8
jmax=80
s1=56
s2=56
s3=56
s4=56
h1=1
h2=2
h3=3
h4=4
i1=<b 0xc000><t><r 32>
random_trailers=1
disable_cookies=1
public_key={p1_hex}
preshared_key={awg_common.ZERO_KEY_HEX}
protocol_version=1
endpoint=198.51.100.77:43210
last_handshake_time_sec=1700000100
rx_bytes=50000
tx_bytes=80000
allowed_ip=10.10.10.2/32
public_key={p2_hex}
preshared_key={awg_common.ZERO_KEY_HEX}
protocol_version=1
allowed_ip=10.10.10.3/32
errno=0

"""
        current = awg_uapi.parse_uapi_get(running_get)

        # Desired conf: keep p1 unchanged (no static Endpoint), remove p2, add p3
        conf_path = self._write_temp_conf(f"""[Interface]
PrivateKey = {kp_srv['privkey']}
ListenPort = 1234
Jc = 5
Jmin = 8
Jmax = 80
S1 = 56
S2 = 56
S3 = 56
S4 = 56
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xc000><t><r 32>
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = {kp_p1['pubkey']}
AllowedIPs = 10.10.10.2/32

[Peer]
PublicKey = {kp_p3['pubkey']}
Endpoint = [2001:db8::3]:1234
AllowedIPs = 10.10.10.4/32, fd00::4/128
PersistentKeepalive = 15-30
""")
        desired = awg_uapi.parse_conf_file(conf_path)
        diff = awg_uapi.build_diff_uapi(desired, current)
        self.assertIsNotNone(diff)
        lines = diff.splitlines()

        # Must NEVER disrupt active sessions or rebind unchanged listen_port
        self.assertNotIn('replace_peers=true', lines)
        self.assertFalse(any(l.startswith('listen_port=') for l in lines))
        self.assertFalse(any(l.startswith('private_key=') for l in lines))
        # Unchanged roaming peer p1 must NOT appear in diff at all
        self.assertNotIn(f'public_key={p1_hex}', lines)
        # Removed peer p2 gets remove=true
        p2_idx = lines.index(f'public_key={p2_hex}')
        self.assertEqual(lines[p2_idx + 1], 'remove=true')
        # Added peer p3 gets full config
        self.assertIn(f'public_key={p3_hex}', lines)
        self.assertIn('endpoint=[2001:db8::3]:1234', lines)
        self.assertIn('persistent_keepalive_interval=15-30', lines)

    def test_diff_syncconf_resets_cleared_obfuscation_and_hpk(self):
        kp_srv = gen_keypair.keypair()
        srv_priv_hex = awg_common.b64_to_hex(kp_srv['privkey'])
        hpk_hex = awg_common.b64_to_hex(gen_keypair.gen_random_key_b64())

        running_get = f"""private_key={srv_priv_hex}
listen_port=1234
jc=5
jmin=8
jmax=80
s1=56
s2=56
s3=56
s4=56
h1=100-200
h2=300-400
h3=500-600
h4=700-800
i1=<b 0xc000><t><r 32>
header_protection_key={hpk_hex}
content_padding_addition=16-96
rekey_after_time=100-140
random_trailers=1
disable_cookies=1
errno=0

"""
        current = awg_uapi.parse_uapi_get(running_get)

        # User clears ALL obfuscation & HPK fields
        conf_path = self._write_temp_conf(f"""[Interface]
PrivateKey = {kp_srv['privkey']}
ListenPort = 1234
RandomTrailers = off
DisableCookies = off
""")
        desired = awg_uapi.parse_conf_file(conf_path)
        diff = awg_uapi.build_diff_uapi(desired, current)
        self.assertIsNotNone(diff)
        kv = dict(l.split('=', 1) for l in diff.splitlines()[1:] if '=' in l)
        self.assertEqual(kv['jc'], '0')
        self.assertEqual(kv['jmin'], '0')
        self.assertEqual(kv['jmax'], '0')
        self.assertEqual(kv['s1'], '0')
        self.assertEqual(kv['s4'], '0')
        self.assertEqual(kv['h1'], '1')
        self.assertEqual(kv['h4'], '4')
        self.assertEqual(kv['i1'], '')
        self.assertEqual(kv['header_protection_key'], awg_common.ZERO_KEY_HEX)
        self.assertEqual(kv['content_padding_addition'], '0')
        self.assertEqual(kv['rekey_after_time'], '0')
        self.assertEqual(kv['random_trailers'], 'false')
        self.assertEqual(kv['disable_cookies'], 'false')

    def test_diff_syncconf_noop_returns_none(self):
        kp_srv = gen_keypair.keypair()
        srv_priv_hex = awg_common.b64_to_hex(kp_srv['privkey'])
        running_get = f"""private_key={srv_priv_hex}
listen_port=1234
h1=1
h2=2
h3=3
h4=4
random_trailers=0
disable_cookies=0
errno=0

"""
        conf_path = self._write_temp_conf(f"""[Interface]
PrivateKey = {kp_srv['privkey']}
ListenPort = 1234
RandomTrailers = off
DisableCookies = off
""")
        diff = awg_uapi.build_diff_uapi(
            awg_uapi.parse_conf_file(conf_path),
            awg_uapi.parse_uapi_get(running_get),
        )
        self.assertIsNone(diff)

    def test_parse_conf_rejects_c_tag_and_preserves_raw_endpoint(self):
        kp_srv = gen_keypair.keypair()
        kp_peer = gen_keypair.keypair()
        bad_conf = self._write_temp_conf(f"""[Interface]
PrivateKey = {kp_srv['privkey']}
I1 = <b 0xc000><c><r 32>
""")
        with self.assertRaises(ValueError):
            awg_uapi.parse_conf_file(bad_conf)

        good_conf = self._write_temp_conf(f"""[Interface]
PrivateKey = {kp_srv['privkey']}
Content_Padding_Addition = 16-96

[Peer]
PublicKey = {kp_peer['pubkey']}
Endpoint = vpn.example.invalid:1234
AllowedIPs = 10.10.10.2/32
""")
        parsed = awg_uapi.parse_conf_file(good_conf, resolve_endpoints=False)
        self.assertEqual(parsed['device']['content_padding_addition'], '16-96')
        peer = parsed['peers'][awg_common.b64_to_hex(kp_peer['pubkey'])]
        self.assertEqual(peer['raw_endpoint'], 'vpn.example.invalid:1234')
        self.assertIsNone(peer['endpoint'])

    def test_binary_health_check_states(self):
        missing = awg_uapi.check_binary_health(os.path.join(tempfile.gettempdir(), 'nonexistent-amneziawg-go-bin'))
        self.assertEqual(missing['status'], 'missing')
        self.assertFalse(missing['awg31_capable'])

    def test_resolve_endpoint_timeout_and_no_dead_cmd_set_peer(self):
        import socket
        import time
        from unittest import mock

        self.assertFalse(hasattr(awg_uapi, 'cmd_set_peer'))

        def slow_getaddrinfo(*_args, **_kwargs):
            time.sleep(2.0)
            return []

        t0 = time.monotonic()
        with mock.patch.object(socket, 'getaddrinfo', side_effect=slow_getaddrinfo):
            res = awg_uapi.resolve_endpoint('slow.example.invalid:1234', timeout=0.15)
        elapsed = time.monotonic() - t0
        self.assertIsNone(res)
        self.assertLess(elapsed, 1.0)


class TestShowAndReresolve(unittest.TestCase):
    def test_awg_show_parse_obfuscation(self):
        raw = """private_key=77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
listen_port=1234
jc=5
s1=56
s2=56
s3=56
s4=56
i1=<b 0xc000><t><r 32>
header_protection_key=33580d11603efd723d5a0fe11fcb6ab64853493a4979ce0d14684b6e5046cbb7
content_padding_addition=16-96
random_trailers=1
disable_cookies=1
public_key=9e409b82aa992a03ca2f04389e401441762a9b2f92a7b30d98cf0896c7730809
endpoint=[2001:db8::1]:5555
allowed_ip=10.10.10.2/32
last_handshake_time_sec=1700000000
rx_bytes=1024
tx_bytes=2048
errno=0
"""
        recs = awg_show.parse_interface_uapi('awg0', raw, 'up')
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]['type'], 'interface')
        for token in ('JC=5', 'S1=56', 'I1=on', 'HPK=on', 'CPA=16-96', 'RT=on', 'DC=on'):
            self.assertIn(token, recs[0]['obfuscation'])
        self.assertEqual(recs[1]['type'], 'peer')
        self.assertEqual(recs[1]['obfuscation'], '')

    def test_reresolve_skips_static_ips(self):
        self.assertFalse(reresolve_dns.is_hostname_endpoint('1.2.3.4:51820'))
        self.assertFalse(reresolve_dns.is_hostname_endpoint('[2001:db8::1]:51820'))
        self.assertFalse(reresolve_dns.is_hostname_endpoint('2001:db8::1:51820'))
        self.assertTrue(reresolve_dns.is_hostname_endpoint('vpn.example.com:1234'))
        self.assertEqual(reresolve_dns.parse_range_hi('100-140', 120), 140)
        self.assertEqual(reresolve_dns.parse_range_hi('200', 120), 200)
        self.assertEqual(
            reresolve_dns.compute_stale_threshold({
                'rekey_after_time': '100-140',
                'keepalive_timeout': '9-14',
                'rekey_timeout': '4-7',
            }),
            161,
        )
        self.assertEqual(reresolve_dns.compute_stale_threshold({}), 135)


class TestPluginIntegrityAndSchemaContract(unittest.TestCase):
    AWG_31_MODEL_FIELDS = (
        'jc', 'jmin', 'jmax',
        's1', 's2', 's3', 's4',
        'h1', 'h2', 'h3', 'h4',
        'i1', 'i2', 'i3', 'i4', 'i5',
        'header_protection_key',
        'content_padding_addition',
        'rekey_after_time',
        'rekey_timeout',
        'reject_after_time',
        'keepalive_timeout',
        'max_handshake_attempts',
        'random_trailers',
        'disable_cookies',
    )

    def test_utf8_no_bom_and_syntax(self):
        for root, dirs, files in os.walk(SRC_DIR):
            if '__pycache__' in dirs:
                dirs.remove('__pycache__')
            for f in files:
                p = os.path.join(root, f)
                with open(p, 'rb') as fh:
                    raw = fh.read()
                self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'UTF-8 BOM in {p}')
                raw.decode('utf-8')
                if f.endswith('.py'):
                    py_compile.compile(p, doraise=True)
                elif f.endswith('.xml'):
                    ET.parse(p)

    def test_awg_31_schema_contract_across_layers(self):
        server_xml = ET.parse(os.path.join(SRC_DIR, 'opnsense', 'mvc', 'app', 'models', 'OPNsense', 'Amneziawg', 'Server.xml')).getroot()
        model_tags = {c.tag for c in server_xml.find('items/servers/server')}
        form_xml = ET.parse(os.path.join(SRC_DIR, 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'Amneziawg', 'forms', 'dialogEditAmneziawgServer.xml')).getroot()
        form_ids = {el.text[len('server.'):] for el in form_xml.findall('.//field/id') if el.text and el.text.startswith('server.')}
        with open(os.path.join(SRC_DIR, 'opnsense', 'service', 'templates', 'OPNsense', 'Amneziawg', 'amneziawg-server.conf'), encoding='utf-8') as fh:
            tpl_txt = fh.read()
        with open(os.path.join(SRC_DIR, 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'Amneziawg', 'Api', 'ClientController.php'), encoding='utf-8') as fh:
            client_ctrl_txt = fh.read()
        with open(os.path.join(SRC_DIR, 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'Amneziawg', 'general.volt'), encoding='utf-8') as fh:
            volt_txt = fh.read()
        uapi_default_keys = {k for k, _ in awg_uapi.DEVICE_DEFAULTS}

        for field in self.AWG_31_MODEL_FIELDS:
            self.assertIn(field, model_tags, f'Missing {field} in Server.xml')
            self.assertIn(field, form_ids, f'Missing {field} in dialogEditAmneziawgServer.xml')
            self.assertIn(f'server_list.{field}', tpl_txt, f'Missing {field} in amneziawg-server.conf')
            self.assertIn(f"'{field}'", client_ctrl_txt, f'Missing {field} in ClientController.php')
            self.assertIn(field, volt_txt, f'Missing {field} in general.volt')
            self.assertIn(field, uapi_default_keys, f'Missing {field} in awg_uapi.DEVICE_DEFAULTS')

    def test_configd_actions_and_api_routes(self):
        actions_path = os.path.join(SRC_DIR, 'opnsense', 'service', 'conf', 'actions.d', 'actions_amneziawg.conf')
        actions = {}
        current_action = None
        with open(actions_path, encoding='utf-8') as fh:
            for line in fh:
                s = line.strip()
                m = re.match(r'^\[([a-zA-Z0-9_]+)\]$', s)
                if m:
                    current_action = m.group(1)
                    actions[current_action] = {}
                    continue
                if current_action and ':' in s:
                    k, v = s.split(':', 1)
                    actions[current_action][k.strip()] = v.strip()
                m2 = re.match(r'^command:(\S+)$', s)
                if m2:
                    rel = m2.group(1)[len('/usr/local/'):].replace('/', os.sep)
                    full = os.path.join(SRC_DIR, rel)
                    self.assertTrue(os.path.isfile(full), f'Missing script {full}')
                    with open(full, 'rb') as sfh:
                        self.assertTrue(sfh.read(2) == b'#!', f'Missing shebang in {full}')

        for required in ('start', 'stop', 'restart', 'status', 'health', 'configure', 'show'):
            self.assertIn(required, actions, f'Missing configd action [{required}]')
        for svc_act in ('start', 'stop', 'restart', 'status', 'configure'):
            self.assertIn('-a', actions[svc_act].get('parameters', ''), f'Action [{svc_act}] must pass -a')

        # Verify read-only diagnostics ACL does NOT grant wildcard service control
        acl_root = ET.parse(os.path.join(SRC_DIR, 'opnsense', 'mvc', 'app', 'models', 'OPNsense', 'Amneziawg', 'ACL', 'ACL.xml')).getroot()
        diag_patterns = {p.text.strip() for p in acl_root.findall('./page-amneziawg-diagnostics/patterns/pattern')}
        self.assertNotIn('api/amneziawg/service/*', diag_patterns)
        self.assertIn('api/amneziawg/service/show', diag_patterns)
        self.assertIn('api/amneziawg/service/status', diag_patterns)
        self.assertIn('api/amneziawg/service/health', diag_patterns)

        # Verify every form field matches its model XML
        for form_name, prefix, xml_rel, xpath in [
            ('dialogEditAmneziawgServer.xml', 'server.', 'Server.xml', 'items/servers/server'),
            ('dialogEditAmneziawgClient.xml', 'client.', 'Client.xml', 'items/clients/client'),
            ('general.xml', 'general.', 'General.xml', 'items'),
        ]:
            mroot = ET.parse(os.path.join(SRC_DIR, 'opnsense', 'mvc', 'app', 'models', 'OPNsense', 'Amneziawg', xml_rel)).getroot()
            valid = {c.tag for c in mroot.find(xpath)}
            froot = ET.parse(os.path.join(SRC_DIR, 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'Amneziawg', 'forms', form_name)).getroot()
            for fid in froot.findall('.//field/id'):
                if fid.text and fid.text.startswith(prefix):
                    self.assertIn(fid.text[len(prefix):], valid, f'Unknown field {fid.text} in {form_name}')

    def test_jinja2_ipv4_and_ipv6_template_rendering(self):
        try:
            import jinja2
        except ImportError:
            self.skipTest('jinja2 not installed')
        tpl_path = os.path.join(SRC_DIR, 'opnsense', 'service', 'templates', 'OPNsense', 'Amneziawg', 'amneziawg-server.conf')
        with open(tpl_path, encoding='utf-8') as fh:
            tpl = jinja2.Template(fh.read())
        kp1, kp2 = gen_keypair.keypair(), gen_keypair.keypair()
        peers_db = {
            'p-v4': {'enabled': '1', 'name': 'v4', 'pubkey': kp2['pubkey'], 'serveraddress': '1.2.3.4', 'serverport': '1234', 'tunneladdress': '10.10.10.2/32'},
            'p-v6': {'enabled': '1', 'name': 'v6', 'pubkey': kp2['pubkey'], 'serveraddress': '2001:db8::1', 'serverport': '1234', 'tunneladdress': 'fd00::2/128'},
            'p-v6b': {'enabled': '1', 'name': 'v6b', 'pubkey': kp2['pubkey'], 'serveraddress': '[2001:db8::2]', 'serverport': '', 'tunneladdress': 'fd00::3/128'},
        }

        class Helpers:
            def exists(self, _): return True
            def toList(self, _):
                return [{
                    'enabled': '1', 'privkey': kp1['privkey'], 'port': '1234', 'tunneladdress': '10.10.10.1/24',
                    'disableroutes': '0', 'gateway': '', 'debug': '0', 'random_trailers': '1', 'disable_cookies': '1',
                    'peers': 'p-v4,p-v6,p-v6b',
                }]
            def getUUID(self, u): return peers_db[u]

        rendered = tpl.render(
            helpers=Helpers(),
            OPNsense={'amneziawg': {'general': {'enabled': '1'}}},
            TARGET_FILTERS={'OPNsense.amneziawg.server.servers.server.0': True, 'OPNsense.amneziawg.server.servers.server': True},
        )
        self.assertIn('Endpoint = 1.2.3.4:1234', rendered)
        self.assertIn('Endpoint = [2001:db8::1]:1234', rendered)
        self.assertIn('Endpoint = [2001:db8::2]:51820', rendered)

    def test_build_pkg_archive_integrity(self):
        build_pkg = _load_module_by_path('build_pkg', os.path.join(ROOT_DIR, 'build_pkg.py'))
        mk = build_pkg.parse_makefile(os.path.join(PLUGIN_DIR, 'Makefile'))
        rev = f"_{mk['PLUGIN_REVISION']}" if mk['PLUGIN_REVISION'] != '0' else ''
        ver = f"{mk['PLUGIN_VERSION']}{rev}"

        with tempfile.TemporaryDirectory() as tmpdir:
            build_pkg.build(output_dir=tmpdir)

            txz_path = os.path.join(tmpdir, f"os-amneziawg-{ver}.txz")
            self.assertTrue(os.path.isfile(txz_path))
            with open(txz_path, 'rb') as fh:
                txz_tar = lzma.decompress(fh.read())

            try:
                import zstandard
                pkg_path = os.path.join(tmpdir, f"os-amneziawg-{ver}.pkg")
                self.assertTrue(os.path.isfile(pkg_path))
                with open(pkg_path, 'rb') as fh:
                    pkg_tar = zstandard.ZstdDecompressor().decompress(fh.read())
                self.assertEqual(pkg_tar, txz_tar)
            except ImportError:
                pass

            expected_exec = {
                '/usr/local/etc/rc.syshook.d/carp/20-amneziawg',
                '/usr/local/opnsense/scripts/amneziawg/awg-service-control.php',
                '/usr/local/opnsense/scripts/amneziawg/awg_show.py',
                '/usr/local/opnsense/scripts/amneziawg/awg_uapi.py',
                '/usr/local/opnsense/scripts/amneziawg/gen_keypair.py',
                '/usr/local/opnsense/scripts/amneziawg/reresolve-dns.py',
            }
            with tarfile.open(fileobj=io.BytesIO(txz_tar), mode='r:') as tf:
                members = tf.getmembers()
                self.assertEqual(members[0].name, '+COMPACT_MANIFEST')
                self.assertEqual(members[1].name, '+MANIFEST')
                manifest = json.loads(tf.extractfile('+MANIFEST').read().decode('utf-8'))
                self.assertEqual(manifest['version'], ver)
                self.assertEqual(manifest['annotations']['product_arch'], 'noarch')
                self.assertIn('pre-deinstall', manifest['scripts'])
                self.assertIn('awg-service-control.php -a stop', manifest['scripts']['pre-deinstall'])
                self.assertIn('chmod 0750 /usr/local/etc/amneziawg', manifest['scripts']['post-install'])

                actual_exec = set()
                for m in members[2:]:
                    data = tf.extractfile(m).read()
                    self.assertNotIn(b'\r\n', data, f'CRLF in {m.name}')
                    self.assertEqual((m.uname, m.gname), ('root', 'wheel'))
                    self.assertEqual(manifest['files'][m.name], '1$' + hashlib.sha256(data).hexdigest())
                    if m.mode == 0o755:
                        actual_exec.add(m.name)
                    else:
                        self.assertEqual(m.mode, 0o644, f'Unexpected mode on {m.name}')
                self.assertEqual(actual_exec, expected_exec)


if __name__ == '__main__':
    unittest.main()
