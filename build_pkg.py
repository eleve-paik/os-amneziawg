#!/usr/bin/env python3
"""
    Cross-platform FreeBSD/OPNsense .pkg builder for Windows & Linux
    Generates authentic FreeBSD pkg packages directly from OPNsense plugin source tree.
"""
import hashlib
import io
import json
import os
import re
import shutil
import tarfile

try:
    import zstandard
    HAS_ZSTD = True
except ImportError:
    HAS_ZSTD = False

import lzma

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(ROOT_DIR, 'plugins', 'net', 'amneziawg')
SRC_DIR = os.path.join(PLUGIN_DIR, 'src')
DIST_DIR = os.path.join(ROOT_DIR, 'work', 'pkg')


def parse_makefile(path):
    info = {
        'PLUGIN_NAME': 'amneziawg',
        'PLUGIN_VERSION': '3.1.0',
        'PLUGIN_REVISION': '1',
        'PLUGIN_COMMENT': 'AmneziaWG 3.1 censorship-resistant VPN tunnel',
        'PLUGIN_MAINTAINER': 'opnsense@amnezia.org',
        'PLUGIN_WWW': 'https://docs.amnezia.org/documentation/amnezia-wg/',
        'PLUGIN_LICENSE': 'BSD2CLAUSE',
        'PLUGIN_TIER': '3',
        'PLUGIN_ABI': '26.7',
        'PLUGIN_ARCH': 'noarch',
    }
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                m = re.match(r'^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$', line)
                if m:
                    info[m.group(1)] = m.group(2).strip()
    return info


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def is_executable(rel_path, content):
    p = rel_path.replace('\\', '/').lower()
    if content.startswith(b'#!') or '/rc.syshook.d/' in f'/{p}':
        return True
    return False


def read_hook_script(filename):
    path = os.path.join(PLUGIN_DIR, filename)
    if not os.path.isfile(path):
        return ''
    with open(path, 'r', encoding='utf-8') as f:
        text = f.read().replace('\r\n', '\n').strip()
    return (text + '\n') if text else ''


def build(output_dir=None):
    dist_dir = output_dir or DIST_DIR
    os.makedirs(dist_dir, exist_ok=True)
    mk_info = parse_makefile(os.path.join(PLUGIN_DIR, 'Makefile'))
    pkg_name = f"os-{mk_info['PLUGIN_NAME']}"
    rev = f"_{mk_info['PLUGIN_REVISION']}" if mk_info['PLUGIN_REVISION'] != '0' else ''
    pkg_version = f"{mk_info['PLUGIN_VERSION']}{rev}"

    desc_path = os.path.join(PLUGIN_DIR, 'pkg-descr')
    desc = ''
    if os.path.exists(desc_path):
        with open(desc_path, 'r', encoding='utf-8') as f:
            desc = f.read().replace('\r\n', '\n').strip()

    # 1. Staging files in memory: virtual_path -> (bytes, is_exec)
    staged = {}

    # Version file (/usr/local/opnsense/version/amneziawg)
    version_json = json.dumps({
        "product_abi": mk_info.get("PLUGIN_ABI", "26.7"),
        "product_arch": mk_info.get("PLUGIN_ARCH", "noarch"),
        "product_conflicts": "",
        "product_email": mk_info.get("PLUGIN_MAINTAINER", "opnsense@amnezia.org"),
        "product_hash": pkg_version,
        "product_id": pkg_name,
        "product_name": mk_info["PLUGIN_NAME"],
        "product_tier": mk_info.get("PLUGIN_TIER", "3"),
        "product_version": pkg_version,
        "product_website": mk_info.get("PLUGIN_WWW", "https://docs.amnezia.org/documentation/amnezia-wg/")
    }, indent=4).replace('\r\n', '\n') + "\n"
    staged[f"/usr/local/opnsense/version/{mk_info['PLUGIN_NAME']}"] = (version_json.encode('utf-8'), False)

    # Collect source files (clean any __pycache__ or .pyc)
    for root, dirs, files in os.walk(SRC_DIR):
        if '__pycache__' in dirs:
            shutil.rmtree(os.path.join(root, '__pycache__'), ignore_errors=True)
            dirs.remove('__pycache__')
        for file in files:
            if file.endswith(('.pyc', '.pyo', '.bak')):
                continue
            full_path = os.path.join(root, file)
            rel_path = os.path.relpath(full_path, SRC_DIR).replace('\\', '/')
            target_path = f"/usr/local/{rel_path}"
            with open(full_path, 'rb') as f:
                content = f.read()
            # Normalize Windows CRLF to Unix LF for all text/script files
            content = content.replace(b'\r\n', b'\n')
            staged[target_path] = (content, is_executable(rel_path, content))

    # 2. Lifecycle scripts (single source of truth shared with FreeBSD make package hooks)
    post_install_pre = read_hook_script('+POST_INSTALL.pre')
    post_install_script = (
        post_install_pre
        + "if [ -f /usr/local/opnsense/scripts/firmware/register.php ]; then /usr/local/opnsense/scripts/firmware/register.php install os-amneziawg; fi\n"
        + "if [ -f /usr/local/etc/rc.d/configd ]; then /usr/local/etc/rc.d/configd restart; fi\n"
        + "if [ -f /usr/local/opnsense/mvc/script/run_migrations.php ]; then /usr/local/opnsense/mvc/script/run_migrations.php OPNsense/Amneziawg; fi\n"
        + "if [ -f /usr/local/etc/rc.configure_plugins ]; then echo \"Reloading plugin configuration\"; /usr/local/etc/rc.configure_plugins POST_INSTALL; fi\n"
        + "if [ -f /usr/local/sbin/configctl ]; then echo -n \"Reloading template OPNsense/Amneziawg: \"; /usr/local/sbin/configctl template reload OPNsense/Amneziawg; fi\n"
        + "if [ -f /usr/local/sbin/configctl ]; then echo -n \"Reloading template OPNsense/Syslog: \"; /usr/local/sbin/configctl template reload OPNsense/Syslog; fi\n"
    )
    pre_deinstall_script = read_hook_script('+PRE_DEINSTALL.pre')
    post_deinstall_script = (
        "if [ -f /usr/local/opnsense/scripts/firmware/register.php ]; then /usr/local/opnsense/scripts/firmware/register.php remove os-amneziawg; fi\n"
        "if [ -f /usr/local/etc/rc.d/configd ]; then /usr/local/etc/rc.d/configd restart; fi\n"
        "if [ -f /usr/local/etc/rc.configure_plugins ]; then echo \"Reloading plugin configuration\"; /usr/local/etc/rc.configure_plugins POST_DEINSTALL; fi\n"
        "if [ -f /usr/local/sbin/configctl ]; then /usr/local/sbin/configctl template reload OPNsense/Syslog; fi\n"
    )

    # 3. Calculate flatsize and files map (using FreeBSD pkg 1$<sha256> format)
    files_map = {}
    flatsize = 0
    for path, (data, _) in sorted(staged.items()):
        files_map[path] = f"1${sha256_bytes(data)}"
        flatsize += len(data)

    annotations = {
        "product_abi": mk_info.get("PLUGIN_ABI", "26.7"),
        "product_arch": mk_info.get("PLUGIN_ARCH", "noarch"),
        "product_conflicts": "",
        "product_email": mk_info.get("PLUGIN_MAINTAINER", "opnsense@amnezia.org"),
        "product_hash": pkg_version,
        "product_id": pkg_name,
        "product_name": mk_info["PLUGIN_NAME"],
        "product_tier": mk_info.get("PLUGIN_TIER", "3"),
        "product_version": pkg_version,
        "product_website": mk_info.get("PLUGIN_WWW", "https://docs.amnezia.org/documentation/amnezia-wg/")
    }

    manifest_dict = {
        "name": pkg_name,
        "version": pkg_version,
        "origin": f"opnsense/{pkg_name}",
        "comment": mk_info["PLUGIN_COMMENT"],
        "desc": desc,
        "maintainer": mk_info["PLUGIN_MAINTAINER"],
        "www": mk_info["PLUGIN_WWW"],
        "abi": "FreeBSD:*:*",
        "arch": "freebsd:*:*",
        "prefix": "/usr/local",
        "flatsize": flatsize,
        "licenselogic": "single",
        "licenses": [mk_info.get("PLUGIN_LICENSE", "BSD2CLAUSE")],
        "categories": ["net"],
        "annotations": annotations,
        "scripts": {
            "post-install": post_install_script,
            "pre-deinstall": pre_deinstall_script,
            "post-deinstall": post_deinstall_script
        },
        "files": files_map
    }

    compact_manifest_dict = dict(manifest_dict)
    compact_manifest_dict.pop("files", None)
    compact_manifest_dict.pop("scripts", None)

    manifest_bytes = (json.dumps(manifest_dict, indent=2) + "\n").encode('utf-8')
    compact_manifest_bytes = (json.dumps(compact_manifest_dict, indent=2) + "\n").encode('utf-8')

    # 4. Generate uncompressed Tar stream in memory (USTAR_FORMAT, preserving leading '/')
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        # +COMPACT_MANIFEST
        ti_compact = tarfile.TarInfo(name="+COMPACT_MANIFEST")
        ti_compact.size = len(compact_manifest_bytes)
        ti_compact.mode = 0o644
        ti_compact.uid = 0
        ti_compact.gid = 0
        ti_compact.uname = "root"
        ti_compact.gname = "wheel"
        tar.addfile(ti_compact, io.BytesIO(compact_manifest_bytes))

        # +MANIFEST
        ti_manifest = tarfile.TarInfo(name="+MANIFEST")
        ti_manifest.size = len(manifest_bytes)
        ti_manifest.mode = 0o644
        ti_manifest.uid = 0
        ti_manifest.gid = 0
        ti_manifest.uname = "root"
        ti_manifest.gname = "wheel"
        tar.addfile(ti_manifest, io.BytesIO(manifest_bytes))

        # Payload files (MUST keep leading '/' to match +MANIFEST keys in FreeBSD libpkg)
        for path, (data, is_exec) in sorted(staged.items()):
            ti = tarfile.TarInfo(name=path)
            ti.size = len(data)
            ti.mode = 0o755 if is_exec else 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "wheel"
            tar.addfile(ti, io.BytesIO(data))

    tar_bytes = tar_buf.getvalue()

    # 5. Compress
    outputs = []

    if HAS_ZSTD:
        pkg_file = os.path.join(dist_dir, f"{pkg_name}-{pkg_version}.pkg")
        cctx = zstandard.ZstdCompressor(level=19)
        compressed = cctx.compress(tar_bytes)
        with open(pkg_file, 'wb') as f:
            f.write(compressed)
        outputs.append((pkg_file, len(compressed), "Zstandard (default FreeBSD/OPNsense format)"))

    txz_file = os.path.join(dist_dir, f"{pkg_name}-{pkg_version}.txz")
    xz_data = lzma.compress(tar_bytes, preset=9)
    with open(txz_file, 'wb') as f:
        f.write(xz_data)
    outputs.append((txz_file, len(xz_data), "XZ (Universal FreeBSD format)"))

    print("=" * 60)
    print(f"Successfully built FreeBSD package: {pkg_name}-{pkg_version}")
    print(f"Total files packaged: {len(staged)}")
    print(f"Uncompressed flatsize: {flatsize:,} bytes")
    print("=" * 60)
    for path, size, desc_fmt in outputs:
        print(f" -> {os.path.basename(path)} ({size:,} bytes) [{desc_fmt}]")
        print(f"    Full Path: {path}")
    print("=" * 60)
    print("Installation on OPNsense:")
    print(f"  pkg add {os.path.basename(outputs[0][0])}")
    print("=" * 60)
    return pkg_name, pkg_version, outputs


if __name__ == '__main__':
    build()
