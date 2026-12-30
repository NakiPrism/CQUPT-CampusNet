#!/usr/bin/ucode
// Single-line probe/auth worker spawned in parallel by daemon.uc.
// Usage: worker.uc <iface> <state_in_json> <result_out_json>
import * as fs from 'fs';
import {
	load_config, parse_json_safe, resolve_iface_runtime, check_v6_health, full_account,
	try_lock, touch_lock, release_lock, rand_int, exec_cmd, shell_quote, log_msg, atomic_write
} from '/usr/lib/campusnet/common.uc';
import { get_secret } from '/usr/lib/campusnet/vault.uc';
import { check_status, probe_internet, login } from '/usr/lib/campusnet/portal.uc';
import { kick_conflicting_sessions } from '/usr/lib/campusnet/selfservice.uc';

let iface = ARGV[0];
let in_file = ARGV[1];
let out_file = ARGV[2];
if (!iface || !out_file) exit(1);

let cfg = load_config();
let globals = cfg.globals;
let line = filter(cfg.lines, (l) => l.iface == iface)[0];
let st = (in_file ? parse_json_safe(fs.readfile(in_file) || '') : null) || {};
if (!line) exit(0);

let lk = try_lock(iface);
if (!lk) exit(0);

function run_worker() {
	let now = time();
	touch_lock(lk);
	st.last_check = now;
	let rt = resolve_iface_runtime(line.iface, line.device);
	st.dev = rt.dev;
	st.ip = rt.ip;
	st.rx_bytes = rt.rx_bytes || 0;
	st.tx_bytes = rt.tx_bytes || 0;

	if (!rt.dev || !rt.carrier || !rt.ip) {
		st.online_uid = '';
		st.online_terminal = '';
		st.mismatch = false;
		st.rtt_ms = 0;
		if (rt.dev && rt.carrier && !rt.ip && globals.auto_dhcp_recover) {
			st.dhcp_misses = (st.dhcp_misses || 0) + 1;
			if (st.dhcp_misses >= 2) {
				st.dhcp_misses = 0;
				exec_cmd('ubus call network.interface.' + shell_quote(line.iface) + ' renew');
				log_msg('info', sprintf('[%s] 检测到链路正常但无 IPv4，已自动触发 DHCP 续期', line.iface));
				st.status = 'not_ready';
				st.msg = '无 IPv4，已自动触发 DHCP 续期';
			} else {
				st.status = 'not_ready';
				st.msg = '等待 DHCP 分配 IPv4';
			}
		} else {
			st.dhcp_misses = 0;
			st.status = 'not_ready';
			st.msg = '接口未就绪或网线未连接';
		}
		atomic_write(out_file, sprintf('%J\n', st), 0o600);
		return;
	}
	st.dhcp_misses = 0;

	touch_lock(lk);
	let chk = check_status(globals, rt.dev);
	if (chk.state == 'online') {
		let net = probe_internet(globals, rt.dev, rt.ip);
		// Self-heal IPv4 default route loss (has IP & portal online, but missing 0.0.0.0/0 route)
		if (globals.auto_dhcp_recover && !rt.has_v4_route) {
			st.v4_route_misses = (st.v4_route_misses || 0) + 1;
			if (st.v4_route_misses >= 2 && (now - (st.last_v4_recover || 0)) >= 180) {
				st.v4_route_misses = 0;
				st.last_v4_recover = now;
				exec_cmd('ubus call network.interface.' + shell_quote(line.iface) + ' renew');
				log_msg('info', sprintf('[%s] 检测到 IPv4 默认路由丢失，已自动触发 DHCP 续期自愈', line.iface));
			}
		} else {
			st.v4_route_misses = 0;
		}
		// Self-heal companion IPv6 RA default route / address loss (wan6 / vwanX_6)
		if (globals.auto_dhcp_recover && globals.ipv6_multiwan && net.ok) {
			let v6_iface = (line.iface == globals.base_iface) ? 'wan6' : (line.iface + '_6');
			let v6 = check_v6_health(v6_iface);
			if (v6.exists && (!v6.has_addr || !v6.has_default_route)) {
				st.v6_misses = (st.v6_misses || 0) + 1;
				if (st.v6_misses >= 2 && (now - (st.last_v6_recover || 0)) >= 180) {
					st.v6_misses = 0;
					st.last_v6_recover = now;
					exec_cmd('ifup ' + shell_quote(v6_iface));
					log_msg('info', sprintf('[%s] 检测到 IPv6 地址或 RA 默认路由丢失，已自动 ifup 自愈', v6_iface));
				}
			} else {
				st.v6_misses = 0;
			}
		}
		st.online_uid = chk.uid;
		st.online_terminal = chk.terminal || line.terminal;
		let expected = lc(full_account(line.account, line.isp));
		let actual = lc(chk.uid || '');
		st.mismatch = !!(expected && actual && actual != expected && actual != lc(line.account));
		st.rtt_ms = net.rtt_ms || 0;
		st.misses = 0;
		st.attempts = 0;
		st.scheduled_at = 0;
		st.next_retry = 0;
		st.halted = false;
		st.last_ok = now;
		st.status = net.ok ? 'online' : 'online_no_net';
		st.msg = st.mismatch
			? sprintf('在线账号(%s)与配置不符，已保持只读', chk.uid)
			: (net.ok ? '已认证且外网正常' : '门户在线，但外网探测未返回 204');
		atomic_write(out_file, sprintf('%J\n', st), 0o600);
		return;
	}

	st.online_uid = '';
	st.online_terminal = '';
	st.mismatch = false;
	st.rtt_ms = 0;

	if (chk.state != 'offline') {
		st.status = 'unreachable';
		st.msg = '无法连接认证服务器';
		atomic_write(out_file, sprintf('%J\n', st), 0o600);
		return;
	}

	if (!line.enabled || !line.auto_reauth) {
		st.status = 'paused';
		st.msg = line.enabled ? '已暂停自动重连' : '线路认证未启用';
		atomic_write(out_file, sprintf('%J\n', st), 0o600);
		return;
	}
	if (st.halted || now < (st.next_retry || 0)) {
		atomic_write(out_file, sprintf('%J\n', st), 0o600);
		return;
	}

	st.misses = (st.misses || 0) + 1;
	if (st.misses < globals.fail_threshold) {
		st.status = 'confirming';
		st.msg = sprintf('确认掉线 (%d/%d)', st.misses, globals.fail_threshold);
		atomic_write(out_file, sprintf('%J\n', st), 0o600);
		return;
	}

	let secret = get_secret(line.iface);
	if (!line.account || !secret) {
		st.status = 'no_credentials';
		st.msg = '未配置账号或密码';
		st.halted = true;
		atomic_write(out_file, sprintf('%J\n', st), 0o600);
		return;
	}

	if (globals.jitter_max > 0 && !(st.scheduled_at > 0)) {
		let delay = rand_int(globals.jitter_max);
		if (delay > 0) {
			st.scheduled_at = now + delay;
			st.status = 'scheduled';
			st.msg = sprintf('错峰排队中 (%ds 后认证)', delay);
			atomic_write(out_file, sprintf('%J\n', st), 0o600);
			return;
		}
	}
	if ((st.scheduled_at || 0) > now) {
		st.status = 'scheduled';
		st.msg = sprintf('错峰排队中 (%ds 后认证)', st.scheduled_at - now);
		atomic_write(out_file, sprintf('%J\n', st), 0o600);
		return;
	}
	st.scheduled_at = 0;

	touch_lock(lk);
	let res = login(globals, line, rt, secret);
	// Optional auto-kick via Self-Service when slot is occupied (180s cooldown prevents loop!)
	if (res.code != 'ok' && res.code != 'already_online' && globals.auto_kick_conflict &&
		(res.code == 'account_error' || res.code == 'auth_error') &&
		(now - (st.last_kick || 0)) >= 180) {
		let kr = kick_conflicting_sessions(globals, line.account, secret, line.terminal, rt.ip, null);
		if (kr.ok && length(kr.kicked) > 0) {
			st.last_kick = now;
			log_msg('info', sprintf('[%s] 已自动踢出 %d 个冲突旧会话，2 秒后重登', line.iface, length(kr.kicked)));
			sleep(2000);
			touch_lock(lk);
			res = login(globals, line, rt, secret);
		}
	}
	if (res.code == 'ok' || res.code == 'already_online') {
		st.misses = 0;
		st.attempts = 0;
		st.next_retry = 0;
		st.halted = false;
		st.last_ok = time();
		st.online_uid = full_account(line.account, line.isp);
		st.online_terminal = line.terminal;
		st.status = 'online';
		st.msg = res.msg;
		log_msg('info', sprintf('[%s] %s (%s / %s)', line.iface, res.msg, st.online_uid, line.terminal));
	} else if (!res.retryable) {
		st.halted = true;
		st.status = res.code;
		st.msg = res.msg;
		log_msg('warn', sprintf('[%s] %s', line.iface, res.msg));
	} else {
		st.attempts = (st.attempts || 0) + 1;
		let wait = 15 * (1 << (st.attempts > 5 ? 5 : st.attempts));
		if (wait > globals.max_backoff) wait = globals.max_backoff;
		st.next_retry = time() + wait;
		st.status = res.code;
		st.msg = sprintf('%s，%d 秒后重试', res.msg, wait);
		log_msg('warn', sprintf('[%s] %s', line.iface, st.msg));
	}
	atomic_write(out_file, sprintf('%J\n', st), 0o600);
}

try {
	run_worker();
} catch (e) {
	log_msg('error', sprintf('[%s] worker 异常: %s', iface, e));
}
release_lock(lk);
