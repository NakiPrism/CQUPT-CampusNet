"""Build universal noarch OpenWrt/ImmortalWrt 25.12 APK package for campusnet-ax6000.

Supports:
  - Native APK v3 (ADB) when `apk mkpkg` is available in PATH
  - Pure-Python APK v2 (concatenated control/data gzip tarballs with SHA-256 datahash)
Includes OpenWrt conffiles metadata so upgrades preserve /etc/config/campusnet.
"""
from pathlib import Path
import argparse, gzip, hashlib, io, shutil, subprocess, tarfile, tempfile, time, zlib

PKG_NAME = 'luci-app-campusnet-ax6000'
PKG_VERSION = '3.0.21-r1'
PKG_DESC = 'Native OpenWrt 25.12 CQUPT dual-stack multi-WAN auth, quota, self-service, uloop/rtnl engine, nftables balancer and CAKE manager'
PKG_LICENSE = 'MIT'
PKG_MAINTAINER = 'Local'
DEPENDS = [
    'luci-base', 'ucode', 'ucode-mod-fs', 'ucode-mod-uci', 'ucode-mod-ubus',
    'ucode-mod-rtnl', 'ucode-mod-uloop',
    'rpcd', 'curl', 'mwan3', 'firewall4', 'nftables',
    'kmod-macvlan', 'kmod-ifb', 'kmod-sched-core', 'kmod-sched-cake', 'tc-tiny',
]
EXEC_PATHS = {
    'etc/init.d/campusnet',
    'etc/init.d/landrop',
    'etc/hotplug.d/iface/95-campusnet',
    'usr/lib/campusnet/daemon.uc',
    'usr/lib/campusnet/worker.uc',
    'usr/lib/campusnet/portal_cleanup.uc',
    'usr/share/landrop/landrop.uc',
    'usr/libexec/rpcd/luci.campusnet',
}
CONFFILES = ['/etc/config/campusnet']

def gzip_bytes(raw):
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, mtime=0, compresslevel=9) as gz:
        gz.write(raw)
    return buf.getvalue()

def build_tar(entries, strip_eof=False):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for name, data, mode in entries:
            info = tarfile.TarInfo(name)
            if name.endswith('/'):
                info.type = tarfile.DIRTYPE
                info.size = 0
            else:
                info.size = len(data)
            info.mode = mode
            info.uid = 0
            info.gid = 0
            info.uname = 'root'
            info.gname = 'root'
            info.mtime = 0
            tar.addfile(info, None if name.endswith('/') else io.BytesIO(data))
    raw = buf.getvalue()
    if strip_eof and raw.endswith(b'\x00' * 1024):
        raw = raw[:-1024]
    return raw

def apk_mkpkg_available():
    apk_bin = shutil.which('apk')
    if not apk_bin:
        return None
    res = subprocess.run([apk_bin, 'mkpkg', '--help'], capture_output=True)
    return apk_bin if res.returncode == 0 else None

def main():
    source = Path(__file__).resolve().parent
    cli = argparse.ArgumentParser(description='Build universal noarch APK for campusnet-ax6000')
    cli.add_argument('--arch', default='noarch')
    cli.add_argument('--format', choices=('auto', 'v3', 'v2'), default='auto')
    args = cli.parse_args()

    root = source / 'root'
    files = []
    by_rel = {}
    for p in sorted(root.rglob('*')):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        raw = p.read_bytes().replace(b'\r\n', b'\n')
        mode = 0o755 if rel in EXEC_PATHS else (0o600 if rel == 'etc/config/campusnet' else 0o644)
        files.append((rel, raw, mode))
        by_rel[rel] = raw

    # Emit OpenWrt apk conffiles metadata so upgrades preserve user config
    conf_list = ('\n'.join(CONFFILES) + '\n').encode('utf-8')
    static_rows = []
    for cf in CONFFILES:
        rel = cf.lstrip('/')
        if rel in by_rel:
            static_rows.append(f'{cf} {hashlib.sha256(by_rel[rel]).hexdigest()}')
    conf_static = ('\n'.join(static_rows) + '\n').encode('utf-8')
    files.append((f'lib/apk/packages/{PKG_NAME}.conffiles', conf_list, 0o644))
    files.append((f'lib/apk/packages/{PKG_NAME}.conffiles_static', conf_static, 0o644))
    files.sort(key=lambda x: x[0])

    out = source / f'{PKG_NAME}-{PKG_VERSION}.apk'
    apk_bin = apk_mkpkg_available() if args.format in ('auto', 'v3') else None
    if args.format == 'v3' and not apk_bin:
        cli.error('apk mkpkg not found in PATH; install apk-tools v3 or use --format v2')

    if apk_bin:
        with tempfile.TemporaryDirectory(dir=source) as tmp:
            pkgroot = Path(tmp) / 'pkgroot'
            for rel, raw, mode in files:
                dst = pkgroot / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(raw)
                dst.chmod(mode)
            cmd = [
                apk_bin, 'mkpkg',
                '--info', f'name:{PKG_NAME}',
                '--info', f'version:{PKG_VERSION}',
                '--info', f'description:{PKG_DESC}',
                '--info', f'arch:{args.arch}',
                '--info', f'license:{PKG_LICENSE}',
                '--info', f'maintainer:{PKG_MAINTAINER}',
                '--info', f'depends:{" ".join(DEPENDS)}',
                '--files', str(pkgroot),
                '--output', str(out),
            ]
            subprocess.run(cmd, check=True)
            assert out.exists() and out.stat().st_size > 0
        fmt = 'v3 (apk mkpkg)'
    else:
        dirs = set()
        for rel, _, _ in files:
            parent = Path(rel).parent
            while parent != Path('.'):
                dirs.add(parent.as_posix() + '/')
                parent = parent.parent
        data_entries = [(d, b'', 0o755) for d in sorted(dirs)] + files
        data_gz = gzip_bytes(build_tar(data_entries, strip_eof=False))
        datahash = hashlib.sha256(data_gz).hexdigest()
        size = sum(len(raw) for _, raw, _ in files)
        pkginfo_lines = [
            f'pkgname = {PKG_NAME}',
            f'pkgver = {PKG_VERSION}',
            f'pkgdesc = {PKG_DESC}',
            f'builddate = {int(time.time())}',
            f'packager = {PKG_MAINTAINER}',
            f'size = {size}',
            f'arch = {args.arch}',
            f'license = {PKG_LICENSE}',
            *[f'depend = {dep}' for dep in DEPENDS],
            f'datahash = {datahash}',
        ]
        pkginfo = ('\n'.join(pkginfo_lines) + '\n').encode('utf-8')
        control_gz = gzip_bytes(build_tar([('.PKGINFO', pkginfo, 0o644)], strip_eof=True))
        out.write_bytes(control_gz + data_gz)

        blob = out.read_bytes()
        d1 = zlib.decompressobj(16 + zlib.MAX_WBITS)
        ctrl_raw = d1.decompress(blob)
        assert d1.eof and d1.unused_data
        d2 = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data_raw = d2.decompress(d1.unused_data)
        assert d2.eof and not d2.unused_data
        assert hashlib.sha256(d1.unused_data).hexdigest() == datahash
        with tarfile.open(fileobj=io.BytesIO(ctrl_raw), mode='r:') as ctrl_tar:
            meta = ctrl_tar.extractfile('.PKGINFO').read().decode('utf-8')
            assert f'pkgname = {PKG_NAME}' in meta and f'arch = {args.arch}' in meta
        with tarfile.open(fileobj=io.BytesIO(data_raw), mode='r:') as data_tar:
            for rel, raw, mode in files:
                assert data_tar.extractfile(rel).read() == raw
                assert data_tar.getmember(rel).mode == mode
        fmt = 'v2 (pure-python)'

    print(f'{out.name} verified [{fmt}, {len(files)} files, {out.stat().st_size} bytes]')

if __name__ == '__main__':
    main()
