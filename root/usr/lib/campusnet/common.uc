// campusnet-ax6000 v3.0.0 common helpers (OpenWrt / ImmortalWrt 25.12 ucode + rtnl)
import * as fs from 'fs';
import { cursor } from 'uci';
import * as ubus from 'ubus';
import * as rtnl from 'rtnl';

const VERSION = '3.0.14';
const MWAN3TRACK_DIR = '/var/run/mwan3track';
const RUN_DIR = '/var/run/campusnet';
const STATE_FILE = '/var/run/campusnet/state.json';
const LOG_FILE = '/var/run/campusnet/campusnet.log';
const PID_FILE = '/var/run/campusnet/daemon.pid';
const EVENTS_FILE = '/var/run/campusnet/events.queue';
const PORTAL_RULE_FILE = RUN_DIR + '/portal_select.json';
const PORTAL_LOCK_NAME = 'portal_select';
const PORTAL_HELPER_PID_FILE = RUN_DIR + '/portal_cleanup.pid';
const PRIVATE_DIR = '/etc/campusnet';
const SECRET_DIR = '/etc/campusnet/secrets';
const XOR_KEY = 0x29;
const LOCK_STALE_SEC = 180;

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const HEX_CHARS = '0123456789abcdef';

function to_str(x) {
	return x == null ? '' : sprintf('%s', x);
}

function rand_int(max_n) {
	if (!max_n || max_n <= 1) return 0;
	let f = fs.open('/dev/urandom', 'r');
	if (f) {
		let b = f.read(4);
		f.close();
		if (b && length(b) == 4) {
			let n = ((ord(b, 0) & 0x7f) << 24) | (ord(b, 1) << 16) | (ord(b, 2) << 8) | ord(b, 3);
			return n % max_n;
		}
	}
	return time() % max_n;
}

function self_pid() {
	let s = fs.readfile('/proc/self/stat');
	if (!s) return 0;
	return int(split(s, ' ')[0] || 0);
}

function shell_quote(s) {
	return "'" + replace(to_str(s), /'/g, "'\\''") + "'";
}

function curl_escape(s) {
	let t = replace(to_str(s), /[\r\n]+/g, ' ');
	t = replace(t, /\\/g, '\\\\');
	return replace(t, /"/g, '\\"');
}

// Shared curl `-K -` stdin config builder. Every value is curl_escape()'d so
// credentials / URLs / headers can never break out of the quoted config value.
function build_curl_config(opts) {
	let lines = [ 'silent', 'show-error' ];
	if (opts.insecure) push(lines, 'insecure');
	if (opts.location) push(lines, 'location');
	push(lines, 'noproxy = "*"');
	push(lines, 'max-time = ' + to_str(opts.timeout || 8));
	if (opts.cookie) {
		push(lines, 'cookie = "' + curl_escape(opts.cookie) + '"');
		push(lines, 'cookie-jar = "' + curl_escape(opts.cookie) + '"');
	}
	push(lines, 'request = "' + curl_escape(opts.method || 'GET') + '"');
	push(lines, 'url = "' + curl_escape(opts.url) + '"');
	if (opts.interface) push(lines, 'interface = "' + curl_escape(opts.interface) + '"');
	if (opts.referer) push(lines, 'header = "Referer: ' + curl_escape(opts.referer) + '"');
	if (opts.ua) push(lines, 'header = "User-Agent: ' + curl_escape(opts.ua) + '"');
	if (opts.content_type) push(lines, 'header = "Content-Type: ' + curl_escape(opts.content_type) + '"');
	if (opts.data != null) push(lines, 'data = "' + curl_escape(opts.data) + '"');
	if (opts.write_code) {
		push(lines, 'output = "/dev/null"');
		push(lines, 'write-out = "%{http_code} %{time_connect}"');
	}
	return join('\n', lines) + '\n';
}

function ensure_dir(path, mode) {
	if (!fs.stat(path)) {
		fs.mkdir(path, mode ?? 0o755);
	}
	if (mode != null) fs.chmod(path, mode);
}

function exec_cmd(cmd, stdin_data) {
	let tmp_in = null;
	let full = cmd;
	if (stdin_data != null) {
		tmp_in = sprintf('%s/in.%d.%d.%d', RUN_DIR, self_pid(), time(), rand_int(1000000));
		ensure_dir(RUN_DIR, 0o700);
		fs.writefile(tmp_in, to_str(stdin_data));
		fs.chmod(tmp_in, 0o600);
		full = cmd + ' < ' + shell_quote(tmp_in);
	}
	let p = fs.popen(full + ' 2>/dev/null; printf "\\n__RC__%d" "$?"', 'r');
	let raw = p ? p.read('all') : '';
	if (p) p.close();
	if (tmp_in != null) fs.unlink(tmp_in);
	let m = match(raw, /\n__RC__([0-9]+)$/);
	let rc = m ? int(m[1]) : 1;
	let out = m ? substr(raw, 0, length(raw) - length(m[0])) : raw;
	return { rc, out: trim(out), raw_out: m ? substr(raw, 0, length(raw) - length(m[0])) : raw };
}

// Remove stdin temp files left behind by exec_cmd() when a process was killed
// mid-call. Only `in.*` files older than max_age_sec are touched; in-flight
// calls never run longer than the curl/openssl timeouts.
function cleanup_stale_inputs(max_age_sec) {
	let entries = fs.lsdir(RUN_DIR);
	if (type(entries) != 'array') return 0;
	let cutoff = time() - (max_age_sec || 600);
	let removed = 0;
	for (let name in entries) {
		if (substr(name, 0, 3) != 'in.') continue;
		let st = fs.stat(RUN_DIR + '/' + name);
		if (st && st.type == 'file' && (st.mtime || 0) < cutoff) {
			fs.unlink(RUN_DIR + '/' + name);
			removed++;
		}
	}
	return removed;
}

function atomic_write(path, content, mode) {
	let tmp = sprintf('%s.tmp.%d.%d', path, self_pid(), rand_int(1000000));
	fs.writefile(tmp, content);
	if (mode != null) fs.chmod(tmp, mode);
	fs.rename(tmp, path);
}

// Delete the temporary portal policy rule (pref 951) and confirm it is really gone.
// Returns true only when the rule is verified absent, so callers may then drop
// portal_select.json; on failure the tracking file is kept for a later retry.
function delete_portal_rule() {
	for (let i = 0; i < 4; i++) {
		let r = exec_cmd('ip -4 rule del pref 951');
		if (r.rc != 0) break;
	}
	let chk = exec_cmd('ip -4 rule show pref 951');
	if (chk.rc != 0) return false;
	return !match(to_str(chk.raw_out), /(^|\n)[ \t]*951:/);
}

function portal_selection_expired(s, now) {
	if (!s || !s.expires) return false;
	if (now == null) now = time();
	return now >= s.expires;
}

function clamp_int(v, def, lo, hi) {
	if (v == null || v === '') return def;
	let n = int(v);
	if (n != n) return def;
	if (n < lo) n = lo;
	if (n > hi) n = hi;
	return n;
}

// Per-interface non-blocking lock directory (POSIX atomic mkdir, safe across ucode processes).
// The owner PID is recorded for liveness checks and `hb` is refreshed by long-running
// workers, so a slow portal call can never let a second worker take over the same line.
function try_lock(name) {
	ensure_dir(RUN_DIR, 0o700);
	let dir = sprintf('%s/lock.%s', RUN_DIR, name);
	let st = fs.stat(dir);
	if (st) {
		let newest = st.mtime || 0;
		let hb = fs.stat(dir + '/hb');
		if (hb && (hb.mtime || 0) > newest) newest = hb.mtime;
		let pid_raw = trim(fs.readfile(dir + '/pid') || '');
		let has_pid = !!match(pid_raw, /^[0-9]+$/);
		let owner_dead = has_pid && !fs.stat('/proc/' + pid_raw);
		if (!owner_dead && (time() - newest) <= LOCK_STALE_SEC) return null;
		fs.unlink(dir + '/hb');
		fs.unlink(dir + '/pid');
		fs.rmdir(dir);
	}
	if (fs.mkdir(dir, 0o700)) {
		fs.writefile(dir + '/pid', sprintf('%d\n', self_pid()));
		fs.writefile(dir + '/hb', sprintf('%d\n', time()));
		return dir;
	}
	return null;
}

// Refresh the heartbeat while a worker is busy with slow network I/O.
function touch_lock(lock_dir) {
	if (!lock_dir) return;
	let raw = trim(fs.readfile(lock_dir + '/pid') || '');
	if (raw != to_str(self_pid())) return;
	fs.writefile(lock_dir + '/hb', sprintf('%d\n', time()));
}

function release_lock(lock_dir) {
	if (!lock_dir) return;
	fs.unlink(lock_dir + '/hb');
	fs.unlink(lock_dir + '/pid');
	fs.rmdir(lock_dir);
}

function b64_encode(str) {
	let s = to_str(str);
	let len = length(s);
	let out = '';
	for (let i = 0; i < len; i += 3) {
		let b0 = ord(s, i);
		let b1 = (i + 1 < len) ? ord(s, i + 1) : 0;
		let b2 = (i + 2 < len) ? ord(s, i + 2) : 0;
		let n = (b0 << 16) | (b1 << 8) | b2;
		out += substr(B64_CHARS, (n >> 18) & 63, 1);
		out += substr(B64_CHARS, (n >> 12) & 63, 1);
		out += (i + 1 < len) ? substr(B64_CHARS, (n >> 6) & 63, 1) : '=';
		out += (i + 2 < len) ? substr(B64_CHARS, n & 63, 1) : '=';
	}
	return out;
}

function b64_decode(raw) {
	let s = trim(to_str(raw));
	let len = length(s);
	if (len == 0 || len % 4 != 0) return null;
	let out = '';
	for (let i = 0; i < len; i += 4) {
		let c0 = index(B64_CHARS, substr(s, i, 1));
		let c1 = index(B64_CHARS, substr(s, i + 1, 1));
		let ch2 = substr(s, i + 2, 1);
		let ch3 = substr(s, i + 3, 1);
		let c2 = ch2 == '=' ? 0 : index(B64_CHARS, ch2);
		let c3 = ch3 == '=' ? 0 : index(B64_CHARS, ch3);
		if (c0 < 0 || c1 < 0 || (ch2 != '=' && c2 < 0) || (ch3 != '=' && c3 < 0)) return null;
		let n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
		out += chr((n >> 16) & 0xff);
		if (ch2 != '=') out += chr((n >> 8) & 0xff);
		if (ch3 != '=') out += chr(n & 0xff);
	}
	return out;
}

function xor_hex_encode(str, key) {
	let k = key ?? XOR_KEY;
	let s = to_str(str);
	let len = length(s);
	let out = '';
	for (let i = 0; i < len; i++) {
		let b = ord(s, i) ^ k;
		out += substr(HEX_CHARS, (b >> 4) & 0xf, 1);
		out += substr(HEX_CHARS, b & 0xf, 1);
	}
	return out;
}

function xor_hex_decode(hex, key) {
	let k = key ?? XOR_KEY;
	let s = lc(trim(to_str(hex)));
	let len = length(s);
	if (len % 2 != 0) return null;
	let out = '';
	for (let i = 0; i < len; i += 2) {
		let hi = index(HEX_CHARS, substr(s, i, 1));
		let lo = index(HEX_CHARS, substr(s, i + 1, 1));
		if (hi < 0 || lo < 0) return null;
		out += chr(((hi << 4) | lo) ^ k);
	}
	return out;
}

function urlencode(str) {
	let s = to_str(str);
	let len = length(s);
	let out = '';
	for (let i = 0; i < len; i++) {
		let ch = substr(s, i, 1);
		let b = ord(s, i);
		if (match(ch, /^[A-Za-z0-9._~-]$/)) {
			out += ch;
		} else {
			out += '%' + uc(substr(HEX_CHARS, (b >> 4) & 0xf, 1) + substr(HEX_CHARS, b & 0xf, 1));
		}
	}
	return out;
}

function is_valid_ipv4(ip) {
	if (!ip || type(ip) != 'string') return false;
	let m = match(ip, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/);
	if (!m || ip == '0.0.0.0') return false;
	for (let i = 1; i <= 4; i++) {
		let o = int(m[i]);
		if (o < 0 || o > 255) return false;
	}
	return true;
}

function is_safe_iface(name) {
	return type(name) == 'string' && length(name) >= 1 && length(name) <= 32 && !!match(name, /^[A-Za-z0-9_]+$/);
}

function is_safe_dev(dev) {
	return type(dev) == 'string' && length(dev) >= 1 && length(dev) <= 32 && !!match(dev, /^[A-Za-z0-9_.-]+$/);
}

function is_valid_mac(mac) {
	if (type(mac) != 'string') return false;
	return !!match(mac, /^[0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5}$/);
}

function normalize_mac_colon(mac) {
	if (!is_valid_mac(mac)) return '';
	let raw = lc(replace(replace(mac, /:/g, ''), /-/g, ''));
	return sprintf('%s:%s:%s:%s:%s:%s',
		substr(raw, 0, 2), substr(raw, 2, 2), substr(raw, 4, 2),
		substr(raw, 6, 2), substr(raw, 8, 2), substr(raw, 10, 2));
}

function normalize_mac_raw(mac) {
	if (!is_valid_mac(mac)) return '000000000000';
	return lc(replace(replace(mac, /:/g, ''), /-/g, ''));
}

function full_account(account, isp) {
	let acc = trim(to_str(account ?? ''));
	if (!acc) return '';
	if (index(acc, '@') >= 0) return acc;
	let s = trim(to_str(isp ?? 'none'));
	if (!s || s == 'none') return acc;
	return acc + '@' + s;
}

function parse_json_safe(str) {
	try {
		return json(str);
	} catch (e) {
		return null;
	}
}

// Enforce school policy: each (account@isp) may occupy at most 1 desktop + 1 mobile slot.
function find_slot_conflict(lines, target_iface, account, isp, terminal) {
	let id = lc(full_account(account, isp));
	if (!id) return null;
	let term = terminal == 'mobile' ? 'mobile' : 'desktop';
	for (let l in lines) {
		if (l.iface == target_iface) continue;
		let other_id = lc(full_account(l.account, l.isp));
		if (other_id && other_id == id && l.terminal == term) {
			return l;
		}
	}
	return null;
}

function load_config() {
	let ctx = cursor();
	let g = ctx.get_all('campusnet', 'main') || {};
	let globals = {
		enabled: g.enabled != '0',
		portal: g.portal || '192.168.200.2',
		portal_port: clamp_int(g.portal_port, 803, 1, 65535),
		logout_port: clamp_int(g.logout_port, 801, 1, 65535),
		self_service_url: g.self_service_url || 'https://202.202.32.120:8443/Self',
		auto_kick_conflict: g.auto_kick_conflict == '1',
		auth_protocol: g.auth_protocol || 'portal_xor',
		program_index: g.program_index || '',
		page_index: g.page_index || '',
		base_iface: g.base_iface || 'wan',
		base_device: g.base_device || '',
		max_lines: int(g.max_lines || 20),
		vwan_prefix: g.vwan_prefix || 'vwan',
		macvlan_prefix: g.macvlan_prefix || 'veth',
		macvlan_mode: index([ 'vepa', 'private', 'bridge' ], g.macvlan_mode) >= 0 ? g.macvlan_mode : 'vepa',
		mwan3_policy: g.mwan3_policy || 'balanced',
		mwan3_track_method: g.mwan3_track_method || 'httping',
		mwan3_track_ip: type(g.mwan3_track_ip) == 'array' ? g.mwan3_track_ip : (g.mwan3_track_ip ? [ g.mwan3_track_ip ] : [ 'connect.rom.miui.com', 'www.baidu.com' ]),
		probe_url: g.probe_url || 'http://connect.rom.miui.com/generate_204',
		traffic_enabled: g.traffic_enabled == '1',
		balance_mode: g.balance_mode || 'mwan3_native',
		cake_enabled: g.cake_enabled != '0',
		cake_diffserv: index([ 'diffserv4', 'besteffort', 'diffserv3' ], g.cake_diffserv) >= 0 ? g.cake_diffserv : 'diffserv4',
		cake_rtt: index([ '30ms', '50ms', '100ms' ], g.cake_rtt) >= 0 ? g.cake_rtt : '30ms',
		ipv6_multiwan: g.ipv6_multiwan != '0',
		default_down_mbit: clamp_int(g.default_down_mbit, 50, 1, 10000),
		default_up_mbit: clamp_int(g.default_up_mbit, 50, 1, 10000),
		check_interval: clamp_int(g.check_interval, 60, 10, 3600),
		max_parallel: clamp_int(g.max_parallel, 4, 1, 8),
		auto_dhcp_recover: g.auto_dhcp_recover != '0',
		jitter_max: clamp_int(g.jitter_max, 12, 0, 120),
		fail_threshold: clamp_int(g.fail_threshold, 2, 1, 10),
		max_backoff: clamp_int(g.max_backoff, 300, 15, 3600),
		request_timeout: clamp_int(g.request_timeout, 8, 2, 60),
		require_https: g.require_https != '0',
	};

	let lines = [];
	ctx.foreach('campusnet', 'line', (s) => {
		let iface = s.iface || s['.name'];
		if (!is_safe_iface(iface)) return;
		push(lines, {
			name: s['.name'],
			iface,
			enabled: s.enabled == '1',
			device: s.device || '',
			owner: s.owner || '',
			account: s.account || '',
			isp: s.isp || 'cmcc',
			terminal: s.terminal == 'mobile' ? 'mobile' : 'desktop',
			protocol: s.protocol || '',
			weight: int(s.weight || 1),
			down_mbit: s.down_mbit ? int(s.down_mbit) : globals.default_down_mbit,
			up_mbit: s.up_mbit ? int(s.up_mbit) : globals.default_up_mbit,
			auto_reauth: s.auto_reauth != '0',
		});
	});
	return { globals, lines };
}

function ubus_iface_info(iface, conn) {
	let own = !conn;
	if (own) conn = ubus.connect();
	if (!conn) return null;
	let res = conn.call('network.interface.' + iface, 'status');
	if (own) conn.disconnect();
	return res;
}

function read_net_bytes(dev) {
	if (!dev || !is_safe_dev(dev)) return { rx: 0, tx: 0 };
	let rx = int(trim(fs.readfile('/sys/class/net/' + dev + '/statistics/rx_bytes') || '0'));
	let tx = int(trim(fs.readfile('/sys/class/net/' + dev + '/statistics/tx_bytes') || '0'));
	return { rx, tx };
}

// Zero-fork Netlink IPv4 rule + route dump for mwan3 device -> table -> fwmark mapping
function rtnl_ipv4_rules() {
	let dev_to_table = {};
	let table_to_mark = {};
	try {
		let rules = rtnl.request(rtnl.const.RTM_GETRULE, rtnl.const.NLM_F_DUMP, { family: rtnl.const.AF_INET }) || [];
		for (let r in rules) {
			let tbl = r.table != null ? to_str(r.table) : '';
			if (!tbl || tbl == '0' || tbl == '253' || tbl == '254' || tbl == '255') continue;
			if (r.fwmark != null && r.fwmask == 0x3f00 && r.fwmark > 0 && r.fwmark < 0x3d00 && (r.fwmark % 256) == 0) {
				if (!table_to_mark[tbl]) table_to_mark[tbl] = sprintf('0x%x', r.fwmark);
			}
		}
		if (length(keys(table_to_mark)) > 0) {
			let routes = rtnl.request(rtnl.const.RTM_GETROUTE, rtnl.const.NLM_F_DUMP, { family: rtnl.const.AF_INET }) || [];
			for (let rt in routes) {
				let tbl = rt.table != null ? to_str(rt.table) : '';
				if (!table_to_mark[tbl] || !rt.oif) continue;
				if (rt.dst == null || rt.dst == '0.0.0.0/0') {
					if (!dev_to_table[rt.oif]) dev_to_table[rt.oif] = tbl;
				}
			}
		}
	} catch (e) {}
	return { dev_to_table, table_to_mark };
}

// One-shot Netlink dump of IPv4/IPv6 addresses, indexed by device name (and IPv4 label).
// Callers handling many interfaces can pass the map to rtnl_dev_addrs() to avoid
// re-dumping the full kernel address table for every line.
function rtnl_addr_map() {
	let map = {};
	try {
		let a4 = rtnl.request(rtnl.const.RTM_GETADDR, rtnl.const.NLM_F_DUMP, { family: rtnl.const.AF_INET }) || [];
		for (let a in a4) {
			if (!a.address) continue;
			let ip = split(to_str(a.address), '/')[0];
			if (!is_valid_ipv4(ip)) continue;
			if (a.dev) {
				if (!map[a.dev]) map[a.dev] = { v4: '', v6: '' };
				if (!map[a.dev].v4) map[a.dev].v4 = ip;
			}
			if (a.label) {
				if (!map[a.label]) map[a.label] = { v4: '', v6: '' };
				if (!map[a.label].v4) map[a.label].v4 = ip;
			}
		}
		let a6 = rtnl.request(rtnl.const.RTM_GETADDR, rtnl.const.NLM_F_DUMP, { family: rtnl.const.AF_INET6 }) || [];
		for (let a in a6) {
			if (!a.dev || !a.address) continue;
			let ip6 = split(to_str(a.address), '/')[0];
			if (match(ip6, /^(fe80:|fd|fc|::1$)/i)) continue;
			if (!map[a.dev]) map[a.dev] = { v4: '', v6: '' };
			if (!map[a.dev].v6) map[a.dev].v6 = ip6;
		}
	} catch (e) {}
	return map;
}

// Zero-fork Netlink global IPv4 & IPv6 address lookup by device name
function rtnl_dev_addrs(target_dev, addr_map) {
	let v4 = '';
	let v6 = '';
	if (!target_dev || !is_safe_dev(target_dev)) return { v4, v6 };
	if (addr_map != null) {
		let e = addr_map[target_dev];
		return e ? { v4: e.v4 || '', v6: e.v6 || '' } : { v4: '', v6: '' };
	}
	try {
		let a4 = rtnl.request(rtnl.const.RTM_GETADDR, rtnl.const.NLM_F_DUMP, { family: rtnl.const.AF_INET }) || [];
		for (let a in a4) {
			if ((a.dev == target_dev || a.label == target_dev) && a.address) {
				let ip = split(to_str(a.address), '/')[0];
				if (is_valid_ipv4(ip)) { v4 = ip; break; }
			}
		}
		let a6 = rtnl.request(rtnl.const.RTM_GETADDR, rtnl.const.NLM_F_DUMP, { family: rtnl.const.AF_INET6 }) || [];
		for (let a in a6) {
			if (a.dev == target_dev && a.address) {
				let ip6 = split(to_str(a.address), '/')[0];
				if (!match(ip6, /^(fe80:|fd|fc|::1$)/i)) { v6 = ip6; break; }
			}
		}
	} catch (e) {}
	return { v4, v6 };
}

// Zero-fork mwan3track tmpfs telemetry (STATUS, latency ms, packet loss %)
function read_mwan3track_info(iface) {
	let dir = MWAN3TRACK_DIR + '/' + iface;
	let st = trim(fs.readfile(dir + '/STATUS') || '');
	let latency = 0;
	let loss = -1;
	let entries = fs.lsdir(dir);
	if (type(entries) == 'array') {
		for (let f in entries) {
			if (substr(f, 0, 8) == 'LATENCY_' && latency == 0) {
				let v = int(trim(fs.readfile(dir + '/' + f) || '0'));
				if (v > 0) latency = v;
			} else if (substr(f, 0, 5) == 'LOSS_' && loss < 0) {
				let raw = trim(fs.readfile(dir + '/' + f) || '');
				if (raw != '') loss = int(raw);
			}
		}
	}
	return { status: st || 'unknown', latency_ms: latency, loss_pct: loss >= 0 ? loss : 0 };
}

function list_mwan3_status_fast() {
	let status = {};
	let dirs = fs.lsdir(MWAN3TRACK_DIR);
	if (type(dirs) == 'array') {
		for (let name in dirs) {
			if (!is_safe_iface(name)) continue;
			let st = trim(fs.readfile(MWAN3TRACK_DIR + '/' + name + '/STATUS') || '');
			if (st) status[name] = st;
		}
	}
	return status;
}

function resolve_iface_runtime(iface, fallback_dev, ubus_conn, addr_map) {
	let info = ubus_iface_info(iface, ubus_conn);
	let dev = (info && (info.l3_device || info.device)) || fallback_dev || '';
	let ip = '';
	if (info && type(info['ipv4-address']) == 'array' && length(info['ipv4-address']) > 0) {
		ip = info['ipv4-address'][0].address || '';
	}
	let has_v4_route = false;
	if (info && type(info.route) == 'array') {
		for (let r in info.route) {
			if (r.target == '0.0.0.0' && int(r.mask ?? -1) == 0) {
				has_v4_route = true;
				break;
			}
		}
	}
	let addrs = dev ? rtnl_dev_addrs(dev, addr_map) : { v4: '', v6: '' };
	if (!ip && addrs.v4) ip = addrs.v4;
	if (!ip && dev && is_safe_dev(dev)) {
		let r = exec_cmd('ip -4 -o addr show dev ' + shell_quote(dev));
		let m = match(r.out, /inet[ \t]+([0-9.]+)\//);
		if (m) ip = m[1];
	}
	let mac = '';
	if (dev && is_safe_dev(dev)) {
		let mf = fs.readfile('/sys/class/net/' + dev + '/address');
		if (mf) mac = trim(mf);
	}
	let carrier = false;
	if (dev && is_safe_dev(dev)) {
		let cf = fs.readfile('/sys/class/net/' + dev + '/carrier');
		carrier = trim(cf || '') == '1';
	}
	let stats = read_net_bytes(dev);
	let up = !!(info && info.up);
	return { iface, dev, ip, ipv6: addrs.v6 || '', has_v4_route, mac, carrier, up, uptime: info?.uptime || 0, rx_bytes: stats.rx, tx_bytes: stats.tx };
}

// Zero-fork ubus check for companion IPv6 interface (wan6 / vwanX_6) address & RA default route health
function check_v6_health(v6_iface) {
	if (!is_safe_iface(v6_iface)) return { exists: false, up: false, has_addr: false, has_default_route: false };
	let info = ubus_iface_info(v6_iface);
	if (!info) return { exists: false, up: false, has_addr: false, has_default_route: false };
	let has_addr = type(info['ipv6-address']) == 'array' && length(info['ipv6-address']) > 0;
	let has_default_route = false;
	if (type(info.route) == 'array') {
		for (let r in info.route) {
			if (r.target == '::' && int(r.mask ?? -1) == 0) {
				has_default_route = true;
				break;
			}
		}
	}
	return { exists: true, up: !!info.up, has_addr, has_default_route };
}

function discover_base_device(globals, ubus_conn) {
	if (globals.base_device && is_safe_dev(globals.base_device)) return globals.base_device;
	let info = ubus_iface_info(globals.base_iface, ubus_conn);
	if (info && (info.l3_device || info.device)) return info.l3_device || info.device;
	let ctx = cursor();
	return ctx.get('network', globals.base_iface, 'device') || ctx.get('network', globals.base_iface, 'ifname') || 'eth1';
}

// Devices defined as UCI `config device` with type macvlan whose parent is base_dev.
// Only these children roll their traffic counters into the base device.
function list_macvlan_children(base_dev) {
	let children = {};
	if (!base_dev || !is_safe_dev(base_dev)) return children;
	let ctx = cursor();
	ctx.foreach('network', 'device', (s) => {
		if (s.type != 'macvlan' || !s.name || !is_safe_dev(s.name)) return;
		if (s.ifname == base_dev) children[s.name] = true;
	});
	return children;
}

function log_msg(level, msg) {
	ensure_dir(RUN_DIR, 0o700);
	let d = localtime();
	let ts = sprintf('%04d-%02d-%02d %02d:%02d:%02d', d.year, d.mon, d.mday, d.hour, d.min, d.sec);
	let line = sprintf('[%s] [%s] %s\n', ts, uc(level), to_str(msg));
	// Serialize append + trim across daemon/worker/rpcd/helper processes so the
	// read-compact-rename step can never lose a line appended by another process.
	// If the lock is temporarily busy we still append (never drop a message).
	let lk = null;
	for (let i = 0; i < 10 && !lk; i++) {
		lk = try_lock('log');
		if (!lk) sleep(10);
	}
	let f = fs.open(LOG_FILE, 'a');
	if (f) {
		f.write(line);
		f.close();
	} else {
		atomic_write(LOG_FILE, line, 0o600);
		if (lk) release_lock(lk);
		return;
	}
	if (lk) {
		let st = fs.stat(LOG_FILE);
		if (st && ((st.mode || 0) & 0o077) != 0) fs.chmod(LOG_FILE, 0o600);
		if (st && (st.size || 0) > 65536) {
			let cur = fs.readfile(LOG_FILE) || '';
			let rows = filter(split(cur, '\n'), (l) => length(l) > 0);
			if (length(rows) > 450) {
				rows = slice(rows, length(rows) - 350);
				atomic_write(LOG_FILE, join('\n', rows) + '\n', 0o600);
			}
		}
		release_lock(lk);
	}
}

function read_logs(max_lines) {
	let raw = fs.readfile(LOG_FILE) || '';
	let rows = filter(split(raw, '\n'), (l) => length(l) > 0);
	let n = max_lines || 120;
	if (length(rows) > n) rows = slice(rows, length(rows) - n);
	return rows;
}

export {
	VERSION, MWAN3TRACK_DIR, RUN_DIR, STATE_FILE, LOG_FILE, PID_FILE, EVENTS_FILE,
	PORTAL_RULE_FILE, PORTAL_LOCK_NAME, PORTAL_HELPER_PID_FILE,
	PRIVATE_DIR, SECRET_DIR, XOR_KEY, LOCK_STALE_SEC,
	to_str, rand_int, self_pid, shell_quote, curl_escape, build_curl_config, ensure_dir, exec_cmd,
	atomic_write, delete_portal_rule, clamp_int, try_lock, touch_lock, release_lock, b64_encode, b64_decode,
	cleanup_stale_inputs, portal_selection_expired,
	xor_hex_encode, xor_hex_decode, urlencode, is_valid_ipv4,
	is_safe_iface, is_safe_dev, is_valid_mac, normalize_mac_colon,
	normalize_mac_raw, full_account, parse_json_safe, find_slot_conflict,
	load_config, ubus_iface_info, read_net_bytes, rtnl_ipv4_rules,
	rtnl_addr_map, rtnl_dev_addrs, read_mwan3track_info, list_mwan3_status_fast,
	resolve_iface_runtime, check_v6_health, discover_base_device, list_macvlan_children, log_msg, read_logs
};
