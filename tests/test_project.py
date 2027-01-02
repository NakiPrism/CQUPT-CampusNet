"""Offline verification suite for campusnet-ax6000 v3.0.21."""
import base64, hashlib, io, json, re, shutil, subprocess, tarfile, zlib
from pathlib import Path
from unittest import SkipTest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_VERSION = '3.0.21'
EXPECTED_PKGVER = '3.0.21-r1'


def xor_hex(s, key=0x29):
    return ''.join(f'{b ^ key:02x}' for b in s.encode('utf-8'))


def test_version_consistency():
    common = (ROOT / 'root/usr/lib/campusnet/common.uc').read_text(encoding='utf-8')
    build_txt = (ROOT / 'build.py').read_text(encoding='utf-8')
    pack_v3 = (ROOT / 'tools/pack-v3-on-router.sh').read_text(encoding='utf-8')
    makefile = (ROOT / 'Makefile').read_text(encoding='utf-8')
    assert f"const VERSION = '{EXPECTED_VERSION}';" in common
    assert f"PKG_VERSION = '{EXPECTED_PKGVER}'" in build_txt
    assert 'VER=$(awk -F\':=\' \'/^PKG_VERSION:=/{v=$2} /^PKG_RELEASE:=/{r=$2} END{print v "-r" r}\' "$ROOT/Makefile")' in pack_v3
    assert 'luci-app-campusnet-ax6000-${VER}-v3.apk' in pack_v3
    assert f'PKG_VERSION:={EXPECTED_VERSION}' in makefile
    assert 'PKG_RELEASE:=1' in makefile


def test_xor_encoding_matches_capture():
    assert xor_hex('dr1003') == '4d5b1819191a'
    assert xor_hex('1') == '18'
    assert xor_hex('0') == '19'
    assert xor_hex('2') == '1b'
    assert xor_hex('4.5.2') == '1d071c071b'
    assert xor_hex('zh-cn') == '5341044a47'
    assert xor_hex('portal_login') == '59465b5d48457645464e4047'
    sample = base64.b64encode(b',0,2024000000@cmcc').decode('ascii')
    dec = bytes(b ^ 0x29 for b in bytes.fromhex(xor_hex(sample))).decode('ascii')
    assert base64.b64decode(dec).decode('ascii') == ',0,2024000000@cmcc'


def test_no_legacy_dependencies():
    build_txt = (ROOT / 'build.py').read_text(encoding='utf-8')
    depends_block = build_txt.split('DEPENDS = [')[1].split(']')[0]
    for forbidden in ('iptables', 'jsdom', 'esbuild', 'luci-compat', 'python3', 'node', 'sqm-scripts'):
        assert forbidden not in depends_block


def test_ucode_imports_and_no_js_apis():
    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    assert "from '/usr/lib/campusnet/validate.uc'" in rpcd
    assert 'validate_global_args' in rpcd and 'validate_line_metrics' in rpcd
    assert re.search(r"import\s*\{[^}]*\bget_secret\b[^}]*\bcopy_secret\b[^}]*\}\s*from\s*'/usr/lib/campusnet/vault\.uc'", rpcd)
    assert re.search(r"import\s*\{[^}]*\bquery_online_sessions\b[^}]*\bkick_conflicting_sessions\b[^}]*\}\s*from\s*'/usr/lib/campusnet/selfservice\.uc'", rpcd)
    assert 'find_slot_conflict' in rpcd
    assert 'import_existing' in rpcd
    assert 'pair_slot' in rpcd and 'pause_line' in rpcd and 'diag_bundle' in rpcd
    assert 'self_online' in rpcd and 'kick_session' in rpcd and 'kick_and_login' in rpcd

    uc_files = list((ROOT / 'root/usr/lib/campusnet').glob('*.uc')) + [ROOT / 'root/usr/libexec/rpcd/luci.campusnet']
    assert len(uc_files) >= 9
    for p in uc_files:
        txt = p.read_text(encoding='utf-8')
        for bad in (r'\bstring\(', r'\bnew RegExp', r'\bMath\.', r'\bgetpid\(', r'\\s', r'\bthrow\s', r'\}\s*finally\s*\{', r'^export\s+function\b'):
            assert not re.search(bad, txt, re.M), f'{p.name} matched forbidden pattern {bad}'

    for lib in ('common.uc', 'validate.uc', 'vault.uc', 'portal.uc', 'selfservice.uc', 'network.uc', 'traffic.uc'):
        txt = (ROOT / 'root/usr/lib/campusnet' / lib).read_text(encoding='utf-8')
        assert re.search(r'\bexport\s*\{[^}]+\};', txt), f'{lib} missing trailing export block'


def test_selfservice_safety_and_contract():
    ss = (ROOT / 'root/usr/lib/campusnet/selfservice.uc').read_text(encoding='utf-8')
    # Credentials must pass strictly via curl `-K -` stdin, never argv
    assert "exec_cmd('curl -4 -K -'" in ss
    assert '/login/verify' in ss
    assert '/dashboard/getOnlineList' in ss
    assert '/dashboard/tooffline' in ss
    assert '/login/logout' in ss
    assert 'fs.unlink(cookie_file)' in ss
    # CAPTCHA must immediately abort without bypass attempts
    assert '验证码错误|请输入验证码' in ss
    assert '自服务要求图形验证码，已停止自动操作' in ss
    # Terminal & own-IP isolation when kicking conflicting sessions
    assert 'if (own_ip && s.ip == own_ip) continue;' in ss
    assert 'if (target_terminal && s.terminal && s.terminal != target_terminal) continue;' in ss
    assert 'normalize_terminal' in ss
    assert 'export { query_online_sessions, kick_conflicting_sessions };' in ss

    # Worker auto-kick must enforce 180s cooldown to prevent kick loops
    wk = (ROOT / 'root/usr/lib/campusnet/worker.uc').read_text(encoding='utf-8')
    assert "from '/usr/lib/campusnet/selfservice.uc'" in wk
    assert 'auto_kick_conflict' in wk
    assert '(now - (st.last_kick || 0)) >= 180' in wk


def test_portal_and_mwan3_bypass_semantics():
    pt = (ROOT / 'root/usr/lib/campusnet/portal.uc').read_text(encoding='utf-8')
    # Probe uses mwan3 sockopt preload with FWMARK=0x3f00 to avoid OUTPUT mark corruption
    assert "const MWAN3_WRAP_SO = '/lib/mwan3/libwrap_mwan3_sockopt.so.1.0';" in pt
    assert 'FWMARK=0x3f00' in pt
    assert 'LD_PRELOAD=%s curl -4 -K -' in pt
    assert 'function probe_internet(globals, dev, ip)' in pt
    assert 'mwan3_bypass: true' in pt
    # ACSetting POST registers desktop (#PC) with ,0,/R6=0 and mobile with ,1,/R6=1
    assert '/eportal/?c=ACSetting&a=Login&url=drappall' in pt
    assert "let r6 = line.terminal == 'mobile' ? '1' : '0';" in pt
    assert "'&0MKKey=123456&R6=' + r6" in pt
    # Pre-login anti-cross-interface guard
    assert "code: 'wrong_path'" in pt

    # Default UCI config uses acsetting_post
    uci_cfg = (ROOT / 'root/etc/config/campusnet').read_text(encoding='utf-8')
    assert "option auth_protocol 'acsetting_post'" in uci_cfg
    assert "option self_service_url 'https://202.202.32.120:8443/Self'" in uci_cfg

    # Worker passes rt.ip to probe_internet for FWMARK wrapper
    wk = (ROOT / 'root/usr/lib/campusnet/worker.uc').read_text(encoding='utf-8')
    assert 'probe_internet(globals, rt.dev, rt.ip)' in wk

    # Network manager pins portal & self-service bypass rules ahead of default_rule
    net = (ROOT / 'root/usr/lib/campusnet/network.uc').read_text(encoding='utf-8')
    assert '/etc/init.d/mwan3 restart' not in net
    assert 'mwan3 ifup' in net and 'mwan3 ifdown' in net
    assert "ctx.set('mwan3', 'campus_portal', 'dest_ip', '192.168.200.0/24')" in net
    assert "ctx.set('mwan3', 'campus_self', 'dest_ip', '202.202.32.0/24')" in net
    assert "ctx.reorder('mwan3', 'campus_portal', 1)" in net
    assert "ctx.reorder('mwan3', 'campus_self', 2)" in net


def test_non_disruptive_and_nft_semantics():
    tr = (ROOT / 'root/usr/lib/campusnet/traffic.uc').read_text(encoding='utf-8')
    # Universal member discovery for both mwan3-nft (inet mwan3) and mwan3 2.12 (ip mangle)
    assert 'function discover_online_members(cfg)' in tr
    assert "exec_cmd('mwan3 interfaces')" in tr
    assert "exec_cmd('ip -4 rule')" in tr
    assert "table: 'mangle'" in tr and "table: 'mwan3'" in tr
    # Exact SYN match, priority -155, non-destructive mark, per-chain counter, zero-churn sync
    assert 'priority -155;' in tr
    assert 'tcp flags & (fin|syn|rst|ack) == syn' in tr
    assert 'counter meta mark set meta mark |' in tr
    assert 'ct mark set ct mark |' in tr
    assert 'numgen inc mod' in tr
    assert 'NFT_SIG_FILE' in tr
    # CAKE download IFB + upload egress + tunable RTT (default 30ms) + parent NIC multi-line upload scaling (cap 2400mbit)
    assert 'ingress ethernet rtt ${target_rtt}' in tr and 'ack-filter ethernet rtt ${target_rtt}' in tr
    assert 'tc qdisc del dev' in tr
    assert 'if (total_up > 2400) total_up = 2400;' in tr
    assert 'rt.dev == base_dev && length(members) > 1 && total_up > up' in tr
    assert 'rtnl_ipv4_rules' in tr and 'list_mwan3_status_fast' in tr

    # Daemon native uloop event loop + parallel execution + instant traffic sync on mwan3 online set changes
    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')
    assert "import * as uloop from 'uloop';" in dm
    assert 'uloop.init();' in dm and 'uloop.run();' in dm and 'uloop.end();' in dm
    assert 'worker.uc' in dm and 'run_batch_parallel' in dm
    assert 'function mwan_online_sig(mwan)' in dm
    assert 'if (sig != last_mwan_sig)' in dm
    assert 'traffic_state = sync_traffic(cur_cfg);' in dm

    # Common native Netlink (rtnl) + tmpfs mwan3track quality reader
    cm = (ROOT / 'root/usr/lib/campusnet/common.uc').read_text(encoding='utf-8')
    assert "import * as rtnl from 'rtnl';" in cm
    assert 'RTM_GETRULE' in cm and 'RTM_GETADDR' in cm
    assert 'read_mwan3track_info' in cm and 'list_mwan3_status_fast' in cm

    # Dual-stack IPv6 multi-WAN + check_quality support in network.uc
    net = (ROOT / 'root/usr/lib/campusnet/network.uc').read_text(encoding='utf-8')
    assert "ctx.set('mwan3', iface, 'check_quality', '1')" in net
    assert 'ipv6_multiwan' in net and 'balanced6' in net and 'default_rule_v6' in net

    wk = (ROOT / 'root/usr/lib/campusnet/worker.uc').read_text(encoding='utf-8')
    assert 'scheduled_at' in wk and 'auto_dhcp_recover' in wk and 'rtt_ms' in wk
    assert 'v4_route_misses' in wk and 'check_v6_health' in wk and 'v6_misses' in wk


def test_json_configs_valid():
    menu = json.loads((ROOT / 'root/usr/share/luci/menu.d/luci-app-campusnet.json').read_text(encoding='utf-8'))
    acl = json.loads((ROOT / 'root/usr/share/rpcd/acl.d/luci-app-campusnet.json').read_text(encoding='utf-8'))
    assert isinstance(menu, dict) and len(menu) > 0
    assert isinstance(acl, dict) and 'luci-app-campusnet' in acl

    # Ensure ACL ubus method list stays in exact sync with rpcd backend
    entry = acl['luci-app-campusnet']
    acl_methods = set(entry['read']['ubus']['luci.campusnet']) | set(entry['write']['ubus']['luci.campusnet'])
    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    methods_block = rpcd.split('const methods = {')[1].split('\n};')[0]
    rpcd_methods = set(re.findall(r'^\t([a-z_]+)\s*:', methods_block, re.M))
    assert acl_methods == rpcd_methods, f'ACL/RPCD mismatch: diff={acl_methods ^ rpcd_methods}'


def test_no_plaintext_password_reveal():
    for p in (ROOT / 'root').rglob('*'):
        if p.is_file():
            txt = p.read_text(encoding='utf-8')
            assert 'action=="reveal"' not in txt
            assert 'return {"ok":True,"password"' not in txt
            assert 'ld-musl-x86_64' not in txt


def test_apk_package_structure():
    apk = ROOT / f'luci-app-campusnet-ax6000-{EXPECTED_PKGVER}.apk'
    assert apk.exists(), f'APK not built: {apk.name}'
    blob = apk.read_bytes()
    d1 = zlib.decompressobj(16 + zlib.MAX_WBITS)
    ctrl_raw = d1.decompress(blob)
    assert d1.eof and d1.unused_data
    d2 = zlib.decompressobj(16 + zlib.MAX_WBITS)
    data_raw = d2.decompress(d1.unused_data)
    assert d2.eof and not d2.unused_data
    actual_hash = hashlib.sha256(d1.unused_data).hexdigest()
    with tarfile.open(fileobj=io.BytesIO(ctrl_raw), mode='r:') as ct:
        meta = ct.extractfile('.PKGINFO').read().decode('utf-8')
        assert f'datahash = {actual_hash}' in meta
        assert 'arch = noarch' in meta
        assert f'pkgver = {EXPECTED_PKGVER}' in meta
    with tarfile.open(fileobj=io.BytesIO(data_raw), mode='r:') as dt:
        names = set(dt.getnames())
        for must_have in (
            'etc/config/campusnet',
            'etc/init.d/campusnet',
            'etc/init.d/landrop',
            'etc/hotplug.d/iface/95-campusnet',
            'lib/apk/packages/luci-app-campusnet-ax6000.conffiles',
            'lib/apk/packages/luci-app-campusnet-ax6000.conffiles_static',
            'usr/lib/campusnet/common.uc',
            'usr/lib/campusnet/validate.uc',
            'usr/lib/campusnet/vault.uc',
            'usr/lib/campusnet/daemon.uc',
            'usr/lib/campusnet/worker.uc',
            'usr/lib/campusnet/portal_cleanup.uc',
            'usr/lib/campusnet/portal.uc',
            'usr/lib/campusnet/selfservice.uc',
            'usr/lib/campusnet/traffic.uc',
            'usr/lib/campusnet/network.uc',
            'usr/libexec/rpcd/luci.campusnet',
            'usr/share/landrop/landrop.uc',
            'usr/share/landrop/index.html',
            'usr/share/landrop/app.js',
            'www/luci-static/resources/view/campusnet/overview.js',
            'www/luci-static/resources/view/campusnet/lines.js',
            'www/luci-static/resources/view/campusnet/settings.js',
            'www/luci-static/resources/view/campusnet/common.js',
        ):
            assert must_have in names, must_have
        for exec_path in (
            'etc/init.d/campusnet',
            'etc/init.d/landrop',
            'etc/hotplug.d/iface/95-campusnet',
            'usr/lib/campusnet/daemon.uc',
            'usr/lib/campusnet/worker.uc',
            'usr/lib/campusnet/portal_cleanup.uc',
            'usr/libexec/rpcd/luci.campusnet',
            'usr/share/landrop/landrop.uc',
        ):
            assert dt.getmember(exec_path).mode == 0o755, exec_path
        assert dt.getmember('etc/config/campusnet').mode == 0o600


def test_logging_lock_and_cake_drift_hardening():
    tr = (ROOT / 'root/usr/lib/campusnet/traffic.uc').read_text(encoding='utf-8')
    # Flow-control sync must log only on effective state transitions, never once per tick.
    assert "log_msg('debug'" not in tr
    assert 'let last_sync_log' in tr
    assert 'function note_sync_log(key, msg)' in tr
    assert 'if (key == last_sync_log) return;' in tr
    assert "sprintf('active|%d|%s|%s'" in tr
    # CAKE signature fast-path must verify the real qdiscs before skipping re-apply.
    assert "tc qdisc show dev ' + shell_quote(ifb)" in tr
    assert "tc qdisc show dev ' + shell_quote(dev)" in tr
    assert 'match(q.out, /qdisc cake /)' in tr
    assert 'if (q_ok) return;' in tr

    cm = (ROOT / 'root/usr/lib/campusnet/common.uc').read_text(encoding='utf-8')
    # Lock: 180s heartbeat-based staleness + owner PID liveness check.
    assert 'const LOCK_STALE_SEC = 180;' in cm
    assert "fs.writefile(dir + '/pid', sprintf('%d\\n', self_pid()));" in cm
    assert "let owner_dead = has_pid && !fs.stat('/proc/' + pid_raw);" in cm
    assert 'function touch_lock(lock_dir)' in cm
    assert "fs.writefile(lock_dir + '/hb', sprintf('%d\\n', time()));" in cm
    assert 'touch_lock,' in cm.split('export {')[1]
    assert "45" not in cm.split('function try_lock')[1].split('function touch_lock')[0]

    wk = (ROOT / 'root/usr/lib/campusnet/worker.uc').read_text(encoding='utf-8')
    assert 'try_lock, touch_lock, release_lock' in wk
    assert wk.count('touch_lock(lk);') >= 4


def test_ipv6_track_targets_reachable_defaults():
    net = (ROOT / 'root/usr/lib/campusnet/network.uc').read_text(encoding='utf-8')
    # Dead DNSPod v6 anycast target (100% loss on campus IPv6) must no longer be generated.
    assert not any('2402:4e00::' in ln and 'track_ip' in ln for ln in net.splitlines())
    assert "ctx.set('mwan3', v6_iface, 'track_ip', [ '2400:3200::1', 'www.baidu.com' ]);" in net


def test_parent_counter_normalization():
    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')
    assert 'function normalize_parent_counters(cur_cfg)' in dm
    assert 'st.raw_rx_bytes' in dm and 'pst.total_rx_bytes' in dm
    assert 'sync_traffic(cur_cfg);' in dm

    tr = (ROOT / 'root/usr/lib/campusnet/traffic.uc').read_text(encoding='utf-8')
    assert 'compute_dynamic_weight' not in tr
    assert 'apply_dynamic_weights' not in tr

    uci_cfg = (ROOT / 'root/etc/config/campusnet').read_text(encoding='utf-8')
    assert 'dynamic_weight' not in uci_cfg


def test_landrop_package_sync_and_hardening():
    src = ROOT / 'tools/landrop'
    pkg_uc = ROOT / 'root/usr/share/landrop/landrop.uc'
    pkg_html = ROOT / 'root/usr/share/landrop/index.html'
    pkg_js = ROOT / 'root/usr/share/landrop/app.js'
    pkg_init = ROOT / 'root/etc/init.d/landrop'
    # tools/landrop is the canonical source; root/ contains the packaged copy.
    assert pkg_uc.read_bytes() == (src / 'landrop.uc').read_bytes()
    assert pkg_html.read_bytes() == (src / 'index.html').read_bytes()
    assert pkg_js.read_bytes() == (src / 'app.js').read_bytes()
    assert pkg_init.read_bytes() == (src / 'landrop.init').read_bytes()

    uc = pkg_uc.read_text(encoding='utf-8')
    for needle in (
        'socket.SO_REUSEPORT', 'fs.realpath', 'function is_within_root(abs)',
        'if (!is_within_root(abs)) return null;',
        "req.method == 'POST' && req.headers['x-landrop'] != '1'",
        'Content-Security-Policy: sandbox', 'X-Content-Type-Options: nosniff',
        'X-Frame-Options: SAMEORIGIN', 'Referrer-Policy: no-referrer',
        'function clip_lock()', 'const CLIP_LOCK',
        '.landrop_part_', 'rand_hex(4)', 'Content-Security-Policy: default-src',
        'function handle_file_stream(sock, req, abs_path, download, safe_download)',
        "let send_mime = safe ? 'application/octet-stream' : mime;",
        "let dl_name = safe ? (fname + '.bin') : fname;",
        "req.query.safe == '1'",
        "let s = type(data) == 'string' ? data : to_str(data);",
    ):
        assert needle in uc, needle
    # main page CSP: scripts come from the same origin only (no inline scripts)
    assert "script-src 'self'; style-src 'self' 'unsafe-inline';" in uc
    assert "script-src 'self' 'unsafe-inline'" not in uc
    assert "if (p == '/app.js' && req.method == 'GET') {" in uc
    assert "send_response(sock, 200, 'OK', 'application/javascript; charset=utf-8', js);" in uc
    # whole-request deadlines bound slow clients that would otherwise pin a worker
    assert 'const REQ_DEADLINE = 120;' in uc and 'const XFER_DEADLINE = 3600;' in uc
    assert 'conn_deadline = time() + REQ_DEADLINE;' in uc
    assert "if (p == '/api/upload' || p == '/api/raw' || p == '/api/download') conn_deadline = time() + XFER_DEADLINE;" in uc
    assert uc.count('if (time() > conn_deadline) break;') == 4

    html = pkg_html.read_text(encoding='utf-8')
    js = pkg_js.read_text(encoding='utf-8')
    # the page script is external and the markup has no inline handlers
    assert '<script src="app.js"></script>' in html
    assert '<script>' not in html
    assert not re.search(r'\son[a-z]+\s*=', html)
    for el_id in ('id="tabFiles"', 'id="tabClip"', 'id="dropzone"', 'id="progressList"', 'id="searchInput"',
                  'id="btnNewFolder"', 'id="btnRefresh"', 'id="btnClearClips"', 'id="btnSendClip"',
                  'id="previewModal"', 'id="btnClosePreview"'):
        assert el_id in html, el_id
    for binding in ("on('tabFiles', 'click'", "on('tabClip', 'click'", "on('dropzone', 'click'",
                    "on('progressList', 'click'", "on('searchInput', 'input'", "on('btnNewFolder', 'click'",
                    "on('btnRefresh', 'click'", "on('btnClearClips', 'click'", "on('btnSendClip', 'click'",
                    "on('previewModal', 'click'", "on('btnClosePreview', 'click'"):
        assert binding in js, binding
    assert "const POST_HEADERS = {'Content-Type': 'application/json', 'X-Landrop': '1'};" in js
    assert "xhr.setRequestHeader('X-Landrop', '1');" in js
    assert 'data-action="rename"' in js and 'data-action="delete"' in js
    assert 'data-crumb=' in js and 'data-action="copy-clip"' in js
    # Filename-derived inline JS handlers (stored XSS vector) must not come back.
    for bad in ('const click = it.is_dir', "onclick=\"loadList('${", 'onclick="openPreview(',
                'onclick="renameItem(', 'onclick="deleteItem(', "onclick=\"deleteClip("):
        assert bad not in html and bad not in js, bad
    # Every state-changing fetch must carry the CSRF header.
    assert js.count('headers: POST_HEADERS') >= 6
    assert 'function isRiskyDownload(name)' in js
    assert '手机安全下载' in html
    assert '&safe=1' in js
    # Lightweight auto-refresh (avoids long-lived SSE pinning the 4 blocking workers)
    for token in ('POLL_INTERVAL_MS', 'listSig', 'clipSig', 'visibilitychange', 'document.hidden', 'nextPollDelay'):
        assert token in js, token

    init = pkg_init.read_text(encoding='utf-8')
    assert 'WORKERS=4' in init and 'procd_open_instance "worker$i"' in init
    assert 'procd_set_param command "$PROG" "$SCRIPT"' in init


def test_v306_code_and_packaging_hardening():
    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    assert 'function is_daemon_running()' in rpcd
    assert "fs.stat('/proc/' + pid)" in rpcd
    assert 'daemon_running: is_daemon_running(),' in rpcd
    assert 'rx_bytes: (st.rx_bytes != null) ? st.rx_bytes : (rt.rx_bytes || 0),' in rpcd
    assert 'tx_bytes: (st.tx_bytes != null) ? st.tx_bytes : (rt.tx_bytes || 0),' in rpcd

    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')
    assert "let draining = EVENTS_FILE + '.draining';" in dm
    assert 'if (!fs.rename(EVENTS_FILE, draining)) return [];' in dm

    tr = (ROOT / 'root/usr/lib/campusnet/traffic.uc').read_text(encoding='utf-8')
    assert 'function list_cake_devs()' in tr
    assert 'let cake_devs = list_cake_devs();' in tr

    vt = (ROOT / 'root/usr/lib/campusnet/vault.uc').read_text(encoding='utf-8')
    assert 'let openssl_cached = null;' in vt
    assert "fs.stat('/usr/bin/openssl')" in vt

    ld = (ROOT / 'tools/landrop/landrop.uc').read_text(encoding='utf-8')
    assert 'send_json(sock, 200, { ok: true, items: read_clips() });' in ld
    assert 'function cleanup_stale_parts(max_age_sec)' in ld
    assert 'cleanup_stale_parts(21600);' in ld

    mk = (ROOT / 'Makefile').read_text(encoding='utf-8')
    assert '/etc/init.d/landrop restart' in mk and '/etc/init.d/landrop stop' in mk

    pack_v3 = (ROOT / 'tools/pack-v3-on-router.sh').read_text(encoding='utf-8')
    assert '--script "post-install:$SCRIPTS/post-install"' in pack_v3
    assert '--script "post-upgrade:$SCRIPTS/post-upgrade"' in pack_v3
    assert '--script "pre-deinstall:$SCRIPTS/pre-deinstall"' in pack_v3
    assert '/etc/init.d/landrop restart' in pack_v3 and '/etc/init.d/landrop stop' in pack_v3


def test_v307_runtime_and_security_hardening():
    cm = (ROOT / 'root/usr/lib/campusnet/common.uc').read_text(encoding='utf-8')
    assert 'function curl_escape(s)' in cm
    assert "fs.open(LOG_FILE, 'a')" in cm
    assert 'atomic_write(LOG_FILE,' in cm

    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')
    assert 'if (!base_dev || st.dev != base_dev)' in dm
    assert 'if (!base_dev || dev != base_dev)' in dm
    assert 'let stats = read_net_bytes(dev);' in dm
    assert 'function cleanup_expired_portal_rule()' in dm
    assert 'cleanup_expired_portal_rule();' in dm
    assert "const PORTAL_RULE_FILE = RUN_DIR + '/portal_select.json';" in cm
    assert "const PORTAL_LOCK_NAME = 'portal_select';" in cm
    assert "const PORTAL_HELPER_PID_FILE = RUN_DIR + '/portal_cleanup.pid';" in cm
    assert 'portal_selection_expired' in cm.split('export {')[1]
    assert 'PORTAL_RULE_FILE' in dm.split("from './common.uc'")[0]
    assert 'PORTAL_LOCK_NAME' in dm.split("from './common.uc'")[0]
    assert 'portal_selection_expired' in dm.split("from './common.uc'")[0]
    assert 'if (!portal_selection_expired(s)) return;' in dm
    assert 'if (portal_selection_expired(s)) {' in dm
    assert 'let lk = try_lock(PORTAL_LOCK_NAME);' in dm
    assert 'raw = fs.readfile(PORTAL_RULE_FILE);' in dm
    assert 'release_lock(lk);' in dm

    tr = (ROOT / 'root/usr/lib/campusnet/traffic.uc').read_text(encoding='utf-8')
    assert 'let rt = (m.dev && m.ip) ? { dev: m.dev, ip: m.ip } : resolve_iface_runtime(m.iface, l?.device);' in tr

    pt = (ROOT / 'root/usr/lib/campusnet/portal.uc').read_text(encoding='utf-8')
    ss = (ROOT / 'root/usr/lib/campusnet/selfservice.uc').read_text(encoding='utf-8')
    assert 'function build_curl_config(opts)' in cm
    assert 'build_curl_config({' in pt and 'build_curl_config({' in ss
    assert 'curl_escape(opts.url)' not in pt and 'curl_escape(opts.url)' not in ss

    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    # No blind background delete and no shell sleeper: the only expiry helper is token-verified.
    assert 'sleep 1200' not in rpcd
    assert "exec_cmd('(/usr/bin/ucode ' + shell_quote(PORTAL_CLEANUP_BIN)" in rpcd
    assert 'atomic_write(PORTAL_RULE_FILE,' in rpcd
    assert 'let lk = try_lock(args.iface);' in rpcd
    assert 'PORTAL_RULE_FILE' in rpcd.split("from '/usr/lib/campusnet/common.uc'")[0]
    assert 'PORTAL_LOCK_NAME' in rpcd.split("from '/usr/lib/campusnet/common.uc'")[0]
    assert 'PORTAL_HELPER_PID_FILE' in rpcd.split("from '/usr/lib/campusnet/common.uc'")[0]
    assert 'portal_selection_expired' in rpcd
    assert 'if (!s || portal_selection_expired(s)) return null;' in rpcd
    assert 'function acquire_portal_lock()' in rpcd
    assert rpcd.count('let lk = acquire_portal_lock();') >= 2
    assert 'release_lock(lk);' in rpcd
    assert "const PORTAL_CLEANUP_BIN = '/usr/lib/campusnet/portal_cleanup.uc';" in rpcd
    assert "let token = sprintf('%x%x%x', time(), rand_int(0x7fffffff), rand_int(0x7fffffff));" in rpcd
    assert 'echo $! > ' in rpcd

    pc = (ROOT / 'root/usr/lib/campusnet/portal_cleanup.uc').read_text(encoding='utf-8')
    assert 'function wait_until_expiry()' in pc
    assert 'lk = try_lock(PORTAL_LOCK_NAME);' in pc
    assert 'portal_selection_expired' in pc.split("from '/usr/lib/campusnet/common.uc'")[0]
    assert "s.token == token && portal_selection_expired(s)" in pc
    assert 'if (delete_portal_rule()) {' in pc
    assert 'release_lock(lk);' in pc

    ov = (ROOT / 'root/www/luci-static/resources/view/campusnet/overview.js').read_text(encoding='utf-8')
    # clear_portal failures must be surfaced: inline check or the shared graded notifier
    cn_js = (ROOT / 'root/www/luci-static/resources/view/campusnet/common.js').read_text(encoding='utf-8')
    assert 'if (r && r.ok === false)' in ov or 'return !!(r && r.ok !== false && !r.error);' in cn_js
    assert 'api.clearPortal()' in ov

    ld = (ROOT / 'tools/landrop/landrop.uc').read_text(encoding='utf-8')
    assert 'socket.SO_RCVTIMEO, 30' in ld
    assert 'function cleanup_stale_parts_dir(dir, cutoff, depth)' in ld
    assert ld.count('X-Content-Type-Options: nosniff') >= 2


def test_v308_input_and_rule_verification():
    cm = (ROOT / 'root/usr/lib/campusnet/common.uc').read_text(encoding='utf-8')
    assert 'function delete_portal_rule()' in cm
    assert "let chk = exec_cmd('ip -4 rule show pref 951');" in cm
    assert "return !match(to_str(chk.raw_out), /(^|\\n)[ \\t]*951:/);" in cm
    assert 'function clamp_int(v, def, lo, hi)' in cm
    assert 'if (n != n) return def;' in cm
    for line in (
        'check_interval: clamp_int(g.check_interval, 60, 10, 3600),',
        'max_backoff: clamp_int(g.max_backoff, 300, 15, 3600),',
        'fail_threshold: clamp_int(g.fail_threshold, 2, 1, 10),',
        'jitter_max: clamp_int(g.jitter_max, 12, 0, 120),',
        'max_parallel: clamp_int(g.max_parallel, 4, 1, 8),',
        'portal_port: clamp_int(g.portal_port, 803, 1, 65535),',
        'default_down_mbit: clamp_int(g.default_down_mbit, 50, 1, 10000),',
        'request_timeout: clamp_int(g.request_timeout, 8, 2, 60),',
    ):
        assert line in cm, line

    nm = (ROOT / 'root/usr/lib/campusnet/network.uc').read_text(encoding='utf-8')
    assert 'function line_mac_supported(iface)' in nm
    assert "return ctx.get('network', 'cn_' + dev) == 'device';" in nm
    assert 'line_mac_supported, set_line_mac,' in nm
    assert 'if (!line_mac_supported(iface)) return false;' in nm

    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')
    assert 'delete_portal_rule' in dm
    assert 'if (delete_portal_rule()) {' in dm
    assert '删除过期门户选路规则失败，保留 portal_select.json 以便重试' in dm
    assert "exec_cmd('ip -4 rule del pref 951');" not in dm

    pc = (ROOT / 'root/usr/lib/campusnet/portal_cleanup.uc').read_text(encoding='utf-8')
    assert 'if (delete_portal_rule()) {' in pc
    assert '保留追踪文件' in pc
    assert "exec_cmd('ip -4 rule del pref 951');" not in pc

    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    validate = (ROOT / 'root/usr/lib/campusnet/validate.uc').read_text(encoding='utf-8')
    assert 'delete_portal_rule' in rpcd and 'line_mac_supported' in rpcd
    assert "'check_interval', 10, 3600, '巡检周期'" in validate
    assert "'max_backoff', 15, 3600, '最大退避时间'" in validate
    assert "'max_parallel', 1, 8, '并发探测线程数'" in validate
    assert 'if (!valid_int(v, r[1], r[2])) {' in validate
    assert '需为 %d–%d 之间的整数' in validate
    assert 'let arg_err = validate_global_args(args);' in rpcd
    assert 'if (!line_mac_supported(iface)) {' in rpcd
    assert '该线路使用物理接口，不支持通过本插件修改 MAC' in rpcd
    assert 'if (!set_line_mac(iface, new_mac)) {' in rpcd
    assert 'if (!delete_portal_rule()) {' in rpcd
    assert '清理旧的门户选路规则失败' in rpcd
    assert "exec_cmd('ip -4 rule del pref 951')" not in rpcd

    js = (ROOT / 'root/www/luci-static/resources/view/campusnet/settings.js').read_text(encoding='utf-8')
    assert 'min: 10, max: 3600' in js
    assert 'min: 15, max: 3600' in js
    assert 'g.jitter_max != null ? g.jitter_max : 12' in js
    assert 'isNaN(parseInt(jitter.value, 10)) ? 12 : parseInt(jitter.value, 10)' in js
    # save failures are surfaced by the shared graded notifier (cn.run)
    assert "保存失败: ' + (r && r.error ? r.error : '未知错误')" in js or 'cn.run(ev.currentTarget, api.saveGlobal(' in js


def test_v309_status_hotpath_children_and_secret_rollback():
    cm = (ROOT / 'root/usr/lib/campusnet/common.uc').read_text(encoding='utf-8')
    assert 'function ubus_iface_info(iface, conn)' in cm
    assert 'function rtnl_addr_map()' in cm
    assert 'function rtnl_dev_addrs(target_dev, addr_map)' in cm
    assert 'function resolve_iface_runtime(iface, fallback_dev, ubus_conn, addr_map)' in cm
    assert 'let info = ubus_iface_info(iface, ubus_conn);' in cm
    assert 'let addrs = dev ? rtnl_dev_addrs(dev, addr_map) :' in cm
    assert 'function discover_base_device(globals, ubus_conn)' in cm
    assert 'function list_macvlan_children(base_dev)' in cm
    assert "if (s.type != 'macvlan' || !s.name || !is_safe_dev(s.name)) return;" in cm
    assert 'if (s.ifname == base_dev) children[s.name] = true;' in cm
    assert 'rtnl_addr_map, rtnl_dev_addrs' in cm
    assert 'list_macvlan_children, log_msg, read_logs' in cm

    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')
    assert 'list_macvlan_children' in dm
    assert 'let children = list_macvlan_children(base_dev);' in dm
    assert '} else if (children[st.dev]) {' in dm

    tr = (ROOT / 'root/usr/lib/campusnet/traffic.uc').read_text(encoding='utf-8')
    assert "const CAKE_CACHE_FILE = RUN_DIR + '/cake_stats.json';" in tr
    assert 'const CAKE_CACHE_TTL = 4;' in tr
    assert 'function collect_cake_stats()' in tr
    assert 'function get_cake_stats()' in tr
    assert 'atomic_write(CAKE_CACHE_FILE,' in tr

    vt = (ROOT / 'root/usr/lib/campusnet/vault.uc').read_text(encoding='utf-8')
    assert 'function is_valid_secret(secret)' in vt
    assert 'export { is_valid_secret, set_secret' in vt
    assert 'if (!is_valid_secret(secret)) return false;' in vt

    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    assert "import * as ubus from 'ubus';" in rpcd
    assert 'rtnl_addr_map, read_mwan3track_info' in rpcd
    assert 'is_valid_secret' in rpcd
    assert 'let ubus_conn = ubus.connect();' in rpcd
    assert 'let addr_map = rtnl_addr_map();' in rpcd
    assert 'let base_dev = discover_base_device(cfg.globals, ubus_conn);' in rpcd
    assert 'resolve_iface_runtime(l.iface, l.device, ubus_conn, addr_map)' in rpcd
    assert 'if (ubus_conn) ubus_conn.disconnect();' in rpcd
    assert 'function rollback_new_line(iface)' in rpcd
    assert 'rollback_new_line(r.iface);' in rpcd
    assert 'if (!has_secret(src.iface)) {' in rpcd
    assert "reply({ ok: false, error: '源线路尚未保存密码，无法一键配对' });" in rpcd
    assert 'if (password && !set_secret(r.iface, password)) {' in rpcd
    assert 'if (!copied) {' in rpcd
    assert 'secret_copied: true' in rpcd
    assert 'if (args.password && length(args.password) > 0) set_secret' not in rpcd

    ov = (ROOT / 'root/www/luci-static/resources/view/campusnet/overview.js').read_text(encoding='utf-8')
    assert 'if (document.hidden) return Promise.resolve();' in ov
    assert '}, this), 10);' in ov


def test_v310_log_lock_helper_lifecycle_and_shared_curl():
    cm = (ROOT / 'root/usr/lib/campusnet/common.uc').read_text(encoding='utf-8')
    assert "try_lock('log')" in cm
    assert 'for (let i = 0; i < 10 && !lk; i++) {' in cm
    assert 'if (st && ((st.mode || 0) & 0o077) != 0) fs.chmod(LOG_FILE, 0o600);' in cm
    assert 'function build_curl_config(opts)' in cm
    assert 'curl_escape, build_curl_config, ensure_dir, exec_cmd' in cm

    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    assert 'let t = sync_traffic(cfg);' not in rpcd
    assert '// The daemon reloads config and owns traffic/CAKE sync after HUP; doing it' in rpcd
    assert "const PORTAL_HELPER_PID_FILE = RUN_DIR + '/portal_cleanup.pid';" in cm
    assert 'PORTAL_HELPER_PID_FILE' in rpcd.split("from '/usr/lib/campusnet/common.uc'")[0]
    assert 'function stop_previous_portal_helper()' in rpcd
    assert "if (index(cmd, 'portal_cleanup.uc') >= 0) exec_cmd('kill ' + pid + ' 2>/dev/null');" in rpcd
    assert rpcd.count('stop_previous_portal_helper();') >= 2
    assert 'echo $! > ' in rpcd
    assert 'sleep 1200' not in rpcd
    assert rpcd.count("try_lock('topology')") >= 4
    assert "reply({ ok: false, error: '线路正在变更中，请稍后重试' });" in rpcd
    assert "let new_password = args.password != null ? to_str(args.password) : '';" in rpcd
    assert 'if (new_password && !is_valid_secret(new_password)) {' in rpcd
    assert "reply({ ok: false, error: '认证协议无效' });" in rpcd
    assert "reply({ ok: false, error: '运营商参数无效' });" in rpcd
    assert 'if (password && !set_secret(r.iface, password)) {' in rpcd
    # daemon identity: never signal / report a recycled PID
    assert 'function daemon_pid()' in rpcd
    assert "if (!fs.stat('/proc/' + pid)) return '';" in rpcd
    assert "if (!cmd || index(cmd, 'daemon.uc') < 0) return '';" in rpcd
    assert "match(cmd, /daemon\\.uc/)" not in rpcd
    assert "match(cmd, /portal_cleanup\\.uc/)" not in rpcd
    assert 'return !!daemon_pid();' in rpcd
    validate = (ROOT / 'root/usr/lib/campusnet/validate.uc').read_text(encoding='utf-8')
    assert "function valid_int(v, lo, hi) {" in validate
    assert 'let n = int(v);' in validate and 'return n == n && n >= lo && n <= hi;' in validate
    # enum / address / device / per-line numeric validation
    assert "return '认证门户 IP 无效';" in validate
    assert "return '主物理 WAN 设备名无效';" in validate
    assert "return '主 WAN 逻辑接口名无效';" in validate
    assert "return 'MWAN3 权重需为 1–100 之间的整数';" in validate
    assert 'reply({ ok: false, error: arg_err });' in rpcd
    assert 'reply({ ok: false, error: metric_err });' in rpcd
    assert "reply({ ok: false, error: 'MAC 地址不能为空（如需更换请填写新的 MAC 地址）' });" in rpcd
    assert 'let mac_arg = args.mac != null ? trim(to_str(args.mac)) : null;' in rpcd
    assert 'add_virtual_line(cfg.globals, { weight: args.weight || 1, mac: mac_arg })' in rpcd
    assert 'int(args.weight) >= 1)' not in rpcd
    assert 'args.down_mbit > 0 ?' not in rpcd

    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')
    assert 'function current_base_dev(cur_cfg)' in dm
    assert 'base_dev_cache = discover_base_device(cur_cfg.globals);' in dm
    assert dm.count('let base_dev = current_base_dev(cur_cfg);') >= 3
    assert "base_dev_cache = '';" in dm
    assert 'let known = {};' in dm
    assert 'if (!known[k]) continue;' in dm
    assert 'line_states = next_states;' in dm
    assert 'rate_samples = next_samples;' in dm
    assert 'function apply_traffic_sync(cur_cfg, ok_msg, err_prefix, mwan)' in dm
    assert 'function prune_state_for_config(cur_cfg)' in dm
    assert "apply_traffic_sync(cur_cfg, null, '流控同步异常: ', mwan);" in dm
    assert 'if (mwan != null) last_mwan_sig = mwan_online_sig(mwan);' in dm
    assert "sprintf('检测到 mwan3 在线线路变化 (%s)，已即时同步流控', sig || 'none')" in dm
    assert "'即时流控同步异常: '" in dm

    wk = (ROOT / 'root/usr/lib/campusnet/worker.uc').read_text(encoding='utf-8')
    assert 'function save_worker_state(out_file, st) {' in wk
    assert wk.count('save_worker_state(out_file, st);') >= 10
    assert wk.count('atomic_write(out_file,') == 1

    nm = (ROOT / 'root/usr/lib/campusnet/network.uc').read_text(encoding='utf-8')
    assert 'function reload_runtime()' in nm
    assert nm.count('reload_runtime();') >= 2
    assert "if (!created) die('接口设备 ' + dev + ' 未创建');" in nm
    assert "return { ok: true, iface, dev, warning };" in nm

    hp = (ROOT / 'root/etc/hotplug.d/iface/95-campusnet').read_text(encoding='utf-8')
    assert "grep -q 'daemon\\.uc'" in hp
    init = (ROOT / 'root/etc/init.d/campusnet').read_text(encoding='utf-8')
    assert "grep -q 'daemon\\.uc'" in init
    lj = (ROOT / 'root/www/luci-static/resources/view/campusnet/lines.js').read_text(encoding='utf-8')
    assert "ui.addNotification(null, E('p', r.warning), 'warning');" in lj
    # the warning stays visible because deletion now refreshes the table locally
    # instead of reloading the page after a delay
    assert 'window.setTimeout(function () { window.location.reload(); }, 2500);' in lj or 'self.refresh();' in lj

    pc = (ROOT / 'root/usr/lib/campusnet/portal_cleanup.uc').read_text(encoding='utf-8')
    assert 'PORTAL_HELPER_PID_FILE' in pc.split("from '/usr/lib/campusnet/common.uc'")[0]
    assert 'function remove_pidfile()' in pc
    assert 'self_pid' in pc
    assert 'for (let i = 0; i < 240; i++) {' in pc
    assert 'if (wait_sec > 30) wait_sec = 30;' in pc
    assert 'remove_pidfile();' in pc

    pt = (ROOT / 'root/usr/lib/campusnet/portal.uc').read_text(encoding='utf-8')
    ss = (ROOT / 'root/usr/lib/campusnet/selfservice.uc').read_text(encoding='utf-8')
    assert 'build_curl_config({' in pt and 'build_curl_config({' in ss
    assert 'curl_escape' not in pt and 'curl_escape' not in ss

    ld = (ROOT / 'tools/landrop/landrop.uc').read_text(encoding='utf-8')
    assert "if (type(v) == 'string') return v;" in ld
    assert 'if (index(raw_name, chr(0)) >= 0) return null;' in ld
    assert "send_json(sock, 400, { ok: false, error: '文件名包含非法字符' });" in ld
    assert 'index(raw_name, chr(0)) >= 0 || !name' in ld
    assert 'index(raw_new, chr(0)) >= 0 || !new_name' in ld
    assert "replace(replace(to_str(filename), chr(0), '')" not in ld

    bt = (ROOT / 'tests/test_runtime_behavior.uc').read_text(encoding='utf-8')
    for needle in ('clamp_nan_default', 'secret_129_bad', 'curl_url_escaped', 'self_cookie_jar', 'nul_index_finds_after_nul'):
        assert needle in bt, needle
    assert 'ALL RUNTIME BEHAVIOR CHECKS PASSED' in bt
    assert 'test_runtime_behavior.uc' in (ROOT / 'README.md').read_text(encoding='utf-8')


def test_frontend_shared_module():
    view = ROOT / 'root/www/luci-static/resources/view/campusnet'
    cm = (view / 'common.js').read_text(encoding='utf-8')
    # LuCI's loader requires a class; views get an instance as `cn`.
    assert cm.startswith("'use strict';\n'require rpc';\n'require ui';\n'require baseclass';")
    assert 'return baseclass.extend({' in cm
    for fn in (
        'function init()',
        'function fmtBytes(n)',
        'function fmtRate(mbps)',
        'function fmtUptime(sec)',
        'function terminalBadge(term)',
        'function statusBadge(st)',
        'function notify(msg, kind)',
        'function isOk(r)',
        'function notifyResult(r, okMsg, failMsg)',
        'function run(btn, promise, opts)',
        'function field(label, el, desc, err)',
        'function makeInput(type, val, placeholder)',
        'function makeSelect(options, selected)',
    ):
        assert fn in cm, fn
    for export in ('api: api', 'init: init', 'fmtBytes: fmtBytes', 'statusBadge: statusBadge',
                   'notifyResult: notifyResult', 'run: run', 'field: field', 'makeInput: makeInput',
                   'makeSelect: makeSelect'):
        assert export in cm, export
    methods = re.findall(r"method: '([a-z_]+)'", cm)
    assert sorted(methods) == sorted([
        'status', 'lines', 'logs', 'diagnose', 'diag_bundle', 'import_existing', 'save_global',
        'apply_bandwidth_all', 'save_line', 'line_add', 'line_delete', 'pair_slot', 'login', 'logout', 'self_online',
        'kick_session', 'kick_and_login', 'pause_line', 'resume_line', 'renew_dhcp', 'login_all',
        'traffic_sync', 'select_portal', 'clear_portal',
    ]), methods
    assert "object: OBJ, method: 'save_global'" in cm
    assert "'auto_dhcp_recover', 'jitter_max', 'fail_threshold', 'max_backoff', 'require_https', 'enabled']" in cm
    for cls in ('.cn-badge{', '.cn-st-ok{', '.cn-grid{', '.cn-card{', '.cn-actions{', '.cn-pre{', '.cn-diag{'):
        assert cls in cm, cls
    assert "if (document.getElementById(STYLE_ID)) return;" in cm

    for page in ('overview.js', 'lines.js', 'settings.js'):
        txt = (view / page).read_text(encoding='utf-8')
        assert "'require view.campusnet.common as cn';" in txt, page
        assert 'var api = cn.api;' in txt, page
        assert 'cn.init();' in txt, page
        assert 'rpc.declare(' not in txt, page
        assert "'require rpc';" not in txt, page
        assert 'function fmtBytes(' not in txt and 'function statusBadge(' not in txt, page
        assert 'function makeInput(' not in txt and 'function field(' not in txt, page

    ov = (view / 'overview.js').read_text(encoding='utf-8')
    assert "E('div', { class: 'cn-grid' }, [" in ov
    assert "class: 'cbi-section cn-card'" in ov
    assert "class: 'cn-card-label'" in ov
    assert "class: 'cn-actions'" in ov
    assert 'cn.terminalBadge(l.online_terminal || l.terminal)' in ov
    assert 'cn.statusBadge(l.auth_status)' in ov

    lj = (view / 'lines.js').read_text(encoding='utf-8')
    assert 'var termPill = cn.terminalBadge(l.terminal);' in lj
    assert "class: 'cn-toolbar'" in lj
    assert 'cn.makeInput(' in lj and 'cn.makeSelect(' in lj

    sj = (view / 'settings.js').read_text(encoding='utf-8')
    assert 'cn.field(' in sj
    assert 'function diagTable(items)' in sj
    assert "(it.ok ? 'cn-st-ok' : 'cn-st-warn')" in sj
    assert "class: 'cn-pre'" in sj

    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    assert 'common.js' in readme


def test_frontend_overview_incremental():
    view = ROOT / 'root/www/luci-static/resources/view/campusnet'
    ov = (view / 'overview.js').read_text(encoding='utf-8')
    cm = (view / 'common.js').read_text(encoding='utf-8')

    # skeleton built once, payload-driven updates instead of a full redraw
    assert 'build: function (container)' in ov
    assert 'update: function (data)' in ov
    assert 'this.build(container);' in ov and 'this.update(data);' in ov
    # polling now goes through pollStatus(self); immediate refreshes use pageRef
    assert 'this.update(fresh);' in ov or 'self.update(fresh);' in ov
    assert "container.innerHTML = '';" not in ov
    assert 'var sig = JSON.stringify(data);' in ov
    assert 'if (sig === refs.lastSig) return;' in ov
    assert 'cn.setText(refs.title' in ov and 'cn.setText(refs.online' in ov
    assert 'cn.fill(refs.alerts, buildAlerts(data));' in ov
    assert 'cn.fill(refs.accBody, accountRows(accounts));' in ov

    # cell-level incremental rows
    assert 'var LINE_CELLS = [' in ov
    assert 'function newLineRow(iface)' in ov
    assert 'function syncLineRow(row, l)' in ov
    assert 'if (row.sigs[i] === sig) continue;' in ov
    assert 'function syncLines(refs, lines)' in ov
    assert 'refs.linesEmpty' in ov
    assert "E('td', { class: 'td', colspan: '8' }, '暂无线路')" in ov
    assert 'row.data = l;' in ov

    # button state + graded notifications + immediate local refresh
    assert ov.count('cn.run(') >= 8
    assert 'function refreshIfOk(r)' in ov
    assert ov.count('.then(refreshIfOk)') >= 10
    assert 'cn.run(ev.currentTarget, api.login(d.iface)' in ov
    assert 'cn.run(ev.currentTarget, api.clearPortal()' in ov
    assert 'cn.run(ev.currentTarget, api.loginAll()' in ov
    assert 'cn.run(ev.currentTarget, api.trafficSync()' in ov

    # portal routing: validated modal instead of prompt()
    assert 'prompt(' not in re.sub(r'//[^\n]*', '', ov)
    assert 'function openPortalModal(iface)' in ov
    assert 'if (!cn.isIPv4(ip)) {' in ov
    assert "err.textContent = '请输入有效的 IPv4 地址（例如 192.168.1.100）';" in ov

    # narrow screens
    assert "class: 'cn-table-wrap'" in ov
    assert '.cn-table-wrap{overflow-x:auto}' in cm
    assert '@media (max-width:720px)' in cm

    # shared helpers used by the page
    for fn in ('function isIPv4(s)', 'function fill(el, nodes)', 'function setText(el, text)'):
        assert fn in cm, fn
    assert "notify((r && (r.error || r.msg)) || failMsg || '操作失败', 'error');" in cm
    assert 'isIPv4: isIPv4' in cm and 'fill: fill' in cm and 'setText: setText' in cm


def test_frontend_lines_form_validation():
    view = ROOT / 'root/www/luci-static/resources/view/campusnet'
    lj = (view / 'lines.js').read_text(encoding='utf-8')
    cm = (view / 'common.js').read_text(encoding='utf-8')

    # local refresh instead of a full page reload
    assert 'refresh: function ()' in lj
    assert 'update: function (data)' in lj
    assert 'return api.lines().then(function (d) {' in lj
    assert 'window.location.reload()' not in lj
    assert 'window.setTimeout' not in lj

    # client-side validation mirroring the rpcd rules
    for fn in (
        'function secretError(value)',
        'function macError(value, ctx)',
        'function validate(values, ctx)',
        'function hasError(errors)',
    ):
        assert fn in lj, fn
    assert 'function intError(label, value, lo, hi)' in cm
    assert 'intError: intError' in cm
    assert 'var MAC_RE = /^[0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5}$/;' in lj
    assert "return (ctx.isNew || !ctx.origMac) ? '' : 'MAC 地址不能为空（如需更换请填写新的 MAC 地址）';" in lj
    assert "return MAC_RE.test(v) ? '' : 'MAC 地址格式无效';" in lj
    assert "cn.intError('MWAN3 权重', values.weight, 1, 100)" in lj
    assert "cn.intError('下行 CAKE 带宽', values.down, 0, 10000)" in lj
    assert "cn.intError('上行 CAKE 带宽', values.up, 0, 10000)" in lj
    assert 'if (hasError(errors)) return;' in lj
    assert "el.addEventListener('input', liveValidate)" in lj
    assert "el.addEventListener('change', liveValidate)" in lj

    # MAC is editable only for plugin-managed MACVLAN lines
    assert "var ctx = { isNew: isNew, macEditable: isNew || !!(sys && sys.managed), origMac: line ? (line.mac || '') : '' };" in lj
    assert 'if (!ctx.macEditable) mac.disabled = true;' in lj
    assert "'该线路使用物理接口，不支持通过本插件修改 MAC'" in lj
    assert "(ctx.macEditable && v.mac !== (line.mac || '')) ? v.mac : null" in lj

    # save / delete / import go through cn.run; the modal stays open on failure
    assert lj.count('cn.run(') >= 3
    assert 'cn.run(btn, api.lineDelete(l.iface)' in lj
    assert 'cn.run(ev.currentTarget, api.importExisting()' in lj
    assert 'if (!cn.isOk(r)) return;' in lj
    assert 'ui.hideModal();' in lj and 'self.refresh();' in lj
    assert "E('td', { class: 'td', colspan: '6' }, '暂无线路')" in lj

    # shared field() accepts an inline error node
    assert 'function field(label, el, desc, err)' in cm
    assert "err || ''" in cm


def test_frontend_settings_form():
    view = ROOT / 'root/www/luci-static/resources/view/campusnet'
    sj = (view / 'settings.js').read_text(encoding='utf-8')

    # field-level validation mirroring rpcd save_global
    for fn in (
        'function portalError(v)',
        'function urlError(v)',
        'function ifaceError(v)',
        'function devError(v)',
        'function hasError(errors)',
    ):
        assert fn in sj, fn
    assert "return cn.isIPv4(v) ? '' : '认证门户 IP 无效';" in sj
    assert "return /^https?:\\/\\//.test(v) ? '' : '自服务系统地址需以 http:// 或 https:// 开头';" in sj
    assert 'return /^[A-Za-z0-9_]{1,32}$/.test(v) ?' in sj
    assert "return (v === '' || /^[A-Za-z0-9_.-]{1,32}$/.test(v)) ? '' :" in sj
    for call in (
        "cn.intError('端口', pport.value, 1, 65535)",
        "cn.intError('默认带宽', downM.value, 1, 10000)",
        "cn.intError('巡检周期', interval.value, 10, 3600)",
        "cn.intError('并发探测线程数', maxPar.value, 1, 8)",
        "cn.intError('错峰抖动上限', jitter.value, 0, 120)",
        "cn.intError('掉线确认阈值', failTh.value, 1, 10)",
        "cn.intError('最大退避时间', backoff.value, 15, 3600)",
    ):
        assert call in sj, call
    assert 'if (hasError(errors)) return;' in sj
    assert "el.addEventListener('input', liveValidate)" in sj

    # save goes through cn.run and keeps the 27 positional arguments
    assert 'cn.run(ev.currentTarget, api.saveGlobal(' in sj
    assert "{ ok: '设置已保存并同步', fail: '保存失败' }" in sj
    assert 'isNaN(parseInt(jitter.value, 10)) ? 12 : parseInt(jitter.value, 10)' in sj

    # structured diagnostics
    assert 'function diagTable(items)' in sj
    assert "'通过 ' + okCount + ' / ' + items.length + ' 项'" in sj
    assert 'cn.fill(diagBox, diagTable(r.items || []));' in sj
    assert "cn.run(ev.currentTarget, api.diagnose(), { fail: '诊断失败' })" in sj
    assert "cn.run(ev.currentTarget, api.diagBundle(), { fail: '导出失败' })" in sj
    cm = (view / 'common.js').read_text(encoding='utf-8')
    assert 'function copyText(text)' in cm and 'copyText: copyText' in cm
    assert 'cn.copyText(txt).then(' in sj
    assert '自动复制失败，请手动选中上方 JSON 复制' in sj

    # logs: level filter, refresh and line cap
    assert "var LOG_LEVELS = [['all', '全部'], ['warn', '仅警告与错误']];" in sj
    assert 'var MAX_LOG_LINES = 500;' in sj
    assert 'logState.all.filter(function (l) { return /\\[(WARN|ERROR)\\]/.test(l); })' in sj
    assert "cn.run(ev.currentTarget, api.logs(), { fail: '读取日志失败' })" in sj
    assert "cn.setText(logCount, '显示 ' + rows.length + ' / ' + logState.all.length + ' 行');" in sj
    assert 'levelSel.addEventListener(\'change\', function () {' in sj


def test_frontend_rpc_contract():
    view = ROOT / 'root/www/luci-static/resources/view/campusnet'
    cm = (view / 'common.js').read_text(encoding='utf-8')
    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    acl = json.loads((ROOT / 'root/usr/share/rpcd/acl.d/luci-app-campusnet.json').read_text(encoding='utf-8'))

    key_to_method = dict(re.findall(r"([A-Za-z]+): rpc\.declare\(\{\s*object: OBJ, method: '([a-z_]+)'", cm))
    assert len(key_to_method) == 24, key_to_method

    methods_block = rpcd.split('const methods = {')[1].split('\n};')[0]
    rpcd_methods = set(re.findall(r'^\t([a-z_]+)\s*:', methods_block, re.M))
    entry = acl['luci-app-campusnet']
    acl_methods = set(entry['read']['ubus']['luci.campusnet']) | set(entry['write']['ubus']['luci.campusnet'])
    assert set(key_to_method.values()) == rpcd_methods
    assert rpcd_methods <= acl_methods

    used = set()
    for page in ('overview.js', 'lines.js', 'settings.js'):
        txt = (view / page).read_text(encoding='utf-8')
        used |= set(re.findall(r'\bapi\.([A-Za-z]+)\(', txt))
        assert 'rpc.declare(' not in txt, page
    assert used, 'no api.* calls found'
    assert used <= set(key_to_method), used - set(key_to_method)

    # no page reloads any more: mutations refresh locally
    for page in ('overview.js', 'lines.js', 'settings.js'):
        assert 'window.location.reload()' not in (view / page).read_text(encoding='utf-8'), page


def test_frontend_ux_polish():
    view = ROOT / 'root/www/luci-static/resources/view/campusnet'
    cm = (view / 'common.js').read_text(encoding='utf-8')
    ov = (view / 'overview.js').read_text(encoding='utf-8')
    lj = (view / 'lines.js').read_text(encoding='utf-8')
    sj = (view / 'settings.js').read_text(encoding='utf-8')

    # shared modal confirmation replaces native confirm()
    assert 'function confirmDialog(title, message, okLabel)' in cm
    assert 'confirmDialog: confirmDialog' in cm
    for page in (ov, lj):
        assert 'cn.confirmDialog(' in page
        assert 'confirm(' not in re.sub(r'//[^\n]*', '', page)

    # polling: consecutive failures back off and warn once
    assert 'function pollStatus(self)' in ov
    assert 'function pollFailed()' in ov
    assert 'if (pollState.failures === 3)' in ov
    assert "cn.notify('状态轮询连续失败，已降低刷新频率', 'warning');" in ov
    assert 'return pollStatus(this);' in ov

    # lines: manual refresh button
    assert "title: '重新读取线路与认证状态（外部改动后使用）'" in lj
    assert "cn.run(ev.currentTarget, self.refresh(), { fail: '刷新失败' });" in lj

    # settings: unsaved-changes tracking
    assert 'var snapshot = function () {' in sj
    assert "dirtyNote.textContent = dirty ? '有未保存的修改' : '';" in sj
    assert "window.addEventListener('beforeunload', function (e) {" in sj
    assert 'saved = snapshot();' in sj


def test_low_priority_cleanup():
    cm = (ROOT / 'root/usr/lib/campusnet/common.uc').read_text(encoding='utf-8')
    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')

    # stdin temp files left by killed exec_cmd() calls are cleaned by the daemon
    assert 'function cleanup_stale_inputs(max_age_sec)' in cm
    assert "if (substr(name, 0, 3) != 'in.') continue;" in cm
    assert 'cleanup_stale_inputs,' in cm.split('export {')[1]
    assert 'cleanup_stale_inputs' in dm.split("from './common.uc'")[0]
    assert 'cleanup_stale_inputs();' in dm

    # a scheduled batch no longer triggers an immediate second full cycle
    assert 'run_cycle(cur_cfg, due);' in dm
    assert dm.count('last_full = time();') >= 3

    # table headers carry scope="col"
    view = ROOT / 'root/www/luci-static/resources/view/campusnet'
    for page, minimum in (('overview.js', 16), ('lines.js', 6), ('settings.js', 3)):
        txt = (view / page).read_text(encoding='utf-8')
        assert txt.count("E('th', { class: 'th', scope: 'col' },") >= minimum, page
        assert "E('th', { class: 'th' }," not in txt, page


def test_traffic_detect_cache():
    tr = (ROOT / 'root/usr/lib/campusnet/traffic.uc').read_text(encoding='utf-8')
    dm = (ROOT / 'root/usr/lib/campusnet/daemon.uc').read_text(encoding='utf-8')
    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')

    # environment probes are cached for the daemon, negative results never are
    assert 'const DETECT_TTL = 300;' in tr
    assert 'function invalidate_detect_cache()' in tr
    assert 'function detect_mwan3_table(force)' in tr
    assert 'function ensure_ingress(base_dev)' in tr
    assert 'mw_tbl_cache = data ? { ts: now, data } : null;' in tr
    assert 'ingress_cache = null;' in tr
    assert 'ensure_ingress(base_dev);' in tr
    assert 'invalidate_detect_cache();' in tr
    assert 'invalidate_detect_cache\n};' in tr

    # invalidated on mwan3 online-set changes and on config reload
    assert 'invalidate_detect_cache } from' in dm
    assert 'if (mwan_online_sig(mwan) != last_mwan_sig) invalidate_detect_cache();' in dm
    assert dm.count('invalidate_detect_cache();') >= 3

    # diagnostics and manual syncs always re-detect
    assert 'get_cake_stats, invalidate_detect_cache' in rpcd
    assert 'let mw_tbl = detect_mwan3_table(true);' in rpcd
    assert rpcd.count('invalidate_detect_cache();') >= 2


def test_apply_bandwidth_all_contract():
    rpcd = (ROOT / 'root/usr/libexec/rpcd/luci.campusnet').read_text(encoding='utf-8')
    assert 'apply_bandwidth_all: {' in rpcd
    assert "else if (method == 'apply_bandwidth_all')" in rpcd
    assert 'validate_line_metrics({ down_mbit: args.down_mbit, up_mbit: args.up_mbit })' in rpcd
    assert "try_lock('topology')" in rpcd.split("else if (method == 'apply_bandwidth_all')")[1].split('} else if')[0]
    sj = (ROOT / 'root/www/luci-static/resources/view/campusnet/settings.js').read_text(encoding='utf-8')
    assert 'api.applyBandwidthAll(d, u)' in sj
    assert '应用到全部线路' in sj


def test_frontend_smoke():
    node = shutil.which('node')
    if not node:
        raise SkipTest('node not found')
    script = ROOT / 'tests/frontend_smoke.js'
    res = subprocess.run([node, str(script)], capture_output=True, text=True, cwd=str(ROOT))
    if res.returncode != 0:
        raise AssertionError('frontend smoke failed:\n' + res.stdout[-4000:] + res.stderr[-2000:])
    assert 'ALL SMOKE CHECKS PASSED' in res.stdout


if __name__ == '__main__':
    for fn in (
        test_version_consistency,
        test_xor_encoding_matches_capture,
        test_no_legacy_dependencies,
        test_ucode_imports_and_no_js_apis,
        test_selfservice_safety_and_contract,
        test_portal_and_mwan3_bypass_semantics,
        test_non_disruptive_and_nft_semantics,
        test_json_configs_valid,
        test_no_plaintext_password_reveal,
        test_apk_package_structure,
        test_logging_lock_and_cake_drift_hardening,
        test_ipv6_track_targets_reachable_defaults,
        test_parent_counter_normalization,
        test_landrop_package_sync_and_hardening,
        test_v306_code_and_packaging_hardening,
        test_v307_runtime_and_security_hardening,
        test_v308_input_and_rule_verification,
        test_v309_status_hotpath_children_and_secret_rollback,
        test_v310_log_lock_helper_lifecycle_and_shared_curl,
        test_frontend_shared_module,
        test_frontend_overview_incremental,
        test_frontend_lines_form_validation,
        test_frontend_settings_form,
        test_frontend_rpc_contract,
        test_frontend_ux_polish,
        test_low_priority_cleanup,
        test_traffic_detect_cache,
        test_apply_bandwidth_all_contract,
        test_frontend_smoke,
    ):
        try:
            fn()
            print('PASS', fn.__name__)
        except SkipTest as e:
            print('SKIP', fn.__name__, '-', e)
