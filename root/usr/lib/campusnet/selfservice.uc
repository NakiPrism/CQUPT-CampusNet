// Dr.COM Self-Service client (https://202.202.32.120:8443/Self) for CampusNet AX6000.
// - Queries real online sessions (IP, MAC, real terminal type: PC vs 移动终端)
// - Kicks ONLY sessions matching the conflicting terminal type (never touches the other slot!)
// - Never attempts to bypass CAPTCHA: aborts immediately if server demands verification code
// - Credentials travel strictly via curl `-K -` stdin config, never in process argv
import * as fs from 'fs';
import {
	RUN_DIR, to_str, rand_int, self_pid, urlencode, ensure_dir,
	exec_cmd, shell_quote, curl_escape, parse_json_safe, log_msg
} from './common.uc';

function bare_account(account) {
	let s = trim(to_str(account ?? ''));
	let at = index(s, '@');
	return at >= 0 ? substr(s, 0, at) : s;
}

function normalize_terminal(raw) {
	let s = lc(trim(to_str(raw ?? '')));
	if (!s) return '';
	if (match(s, /移动|手机|mobile|android|iphone|ios|pad/)) return 'mobile';
	if (match(s, /pc|电脑|desktop|windows|mac|linux/)) return 'desktop';
	return '';
}

function curl_self(cookie_file, opts) {
	let lines = [
		'silent',
		'show-error',
		'insecure',
		'location',
		'noproxy = "*"',
		'max-time = ' + to_str(opts.timeout || 10),
		'cookie = "' + curl_escape(cookie_file) + '"',
		'cookie-jar = "' + curl_escape(cookie_file) + '"',
		'request = "' + curl_escape(opts.method || 'GET') + '"',
		'url = "' + curl_escape(opts.url) + '"',
	];
	if (opts.referer) push(lines, 'header = "Referer: ' + curl_escape(opts.referer) + '"');
	if (opts.content_type) push(lines, 'header = "Content-Type: ' + curl_escape(opts.content_type) + '"');
	if (opts.data != null) push(lines, 'data = "' + curl_escape(opts.data) + '"');
	return exec_cmd('curl -4 -K -', join('\n', lines) + '\n');
}

function self_login(base, cookie_file, account, password) {
	let bare = bare_account(account);
	if (!bare || !password) return { ok: false, error: '账号或密码为空' };

	let login_url = base + '/login/';
	let r1 = curl_self(cookie_file, { url: login_url, method: 'GET' });
	if (r1.rc != 0 || !r1.raw_out) return { ok: false, error: '无法连接自服务网站 ' + base };

	let cm = match(r1.raw_out, /name="checkcode"[ \t]+value="([^"]+)"/);
	let checkcode = cm ? cm[1] : '';

	// Initialize session state just like the browser page does
	curl_self(cookie_file, {
		url: sprintf('%s/login/randomCode?t=0.%d', base, rand_int(999999)),
		method: 'GET',
		referer: login_url,
	});

	let form = 'foo=&bar=&checkcode=' + urlencode(checkcode) +
		'&account=' + urlencode(bare) +
		'&password=' + urlencode(password) +
		'&code=';

	let r2 = curl_self(cookie_file, {
		url: base + '/login/verify',
		method: 'POST',
		referer: login_url,
		content_type: 'application/x-www-form-urlencoded',
		data: form,
	});
	if (r2.rc != 0 || !r2.raw_out) return { ok: false, error: '自服务登录请求失败' };

	// Verify we landed on dashboard, NOT back on login page with error/captcha
	if (match(r2.raw_out, /dashboard\/getOnlineList|在线信息|注销登录/)) {
		return { ok: true };
	}
	if (match(r2.raw_out, /验证码错误|请输入验证码/)) {
		return { ok: false, error: '自服务要求图形验证码，已停止自动操作' };
	}
	if (match(r2.raw_out, /密码错误|账号不存在|用户名或密码/)) {
		return { ok: false, error: '自服务账号或密码错误' };
	}
	return { ok: false, error: '自服务登录未进入控制台（可能会话受限或需手动验证）' };
}

function fetch_online_list(base, cookie_file) {
	let url = sprintf('%s/dashboard/getOnlineList?t=0.%d&order=asc', base, rand_int(999999));
	let r = curl_self(cookie_file, { url, method: 'GET', referer: base + '/dashboard' });
	if (r.rc != 0 || !r.raw_out) return { ok: false, error: '拉取自服务在线列表失败', sessions: [] };

	let arr = parse_json_safe(r.raw_out);
	if (type(arr) == 'object' && type(arr.rows) == 'array') arr = arr.rows;
	if (type(arr) != 'array') return { ok: false, error: '自服务在线列表格式异常', sessions: [] };

	let sessions = [];
	for (let row in arr) {
		if (type(row) != 'object') continue;
		let sid = to_str(row.sessionId ?? row.sessionid ?? row.fldsessionid ?? row.fldSessionId ?? row.id ?? '');
		if (!sid) {
			for (let k in keys(row)) {
				if (match(k, /session/i) && row[k] != null && to_str(row[k]) != '') {
					sid = to_str(row[k]);
					break;
				}
			}
		}
		let ip = to_str(row.ip ?? row.userip ?? row.wlanuserip ?? '');
		let mac = to_str(row.mac ?? row.usermac ?? '');
		let traw = to_str(row.terminalType ?? row.devicetype ?? row.terminal ?? row.type ?? '');
		let uptime = to_str(row.addtime ?? row.loginTime ?? '');
		push(sessions, {
			sessionid: sid,
			ip,
			mac,
			terminal_raw: traw,
			terminal: normalize_terminal(traw),
			login_time: uptime,
			raw_keys: sid ? null : keys(row),
		});
	}
	return { ok: true, sessions };
}

function self_logout(base, cookie_file) {
	curl_self(cookie_file, { url: base + '/login/logout', method: 'GET' });
	fs.unlink(cookie_file);
}

function query_online_sessions(globals, account, password) {
	let base = replace(trim(to_str(globals.self_service_url || 'https://202.202.32.120:8443/Self')), /\/+$/, '');
	ensure_dir(RUN_DIR, 0o700);
	let cookie_file = sprintf('%s/self.%d.%d.ck', RUN_DIR, self_pid(), rand_int(1000000));
	let res = null;
	try {
		let lg = self_login(base, cookie_file, account, password);
		if (!lg.ok) {
			res = { ok: false, error: lg.error, sessions: [] };
		} else {
			res = fetch_online_list(base, cookie_file);
		}
	} catch (e) {
		res = { ok: false, error: '自服务异常: ' + to_str(e), sessions: [] };
	}
	self_logout(base, cookie_file);
	return res;
}

// Kick sessions matching `target_terminal` ('desktop'|'mobile', or 'all' if empty) whose IP != own_ip
function kick_conflicting_sessions(globals, account, password, target_terminal, own_ip, specific_sid) {
	let base = replace(trim(to_str(globals.self_service_url || 'https://202.202.32.120:8443/Self')), /\/+$/, '');
	ensure_dir(RUN_DIR, 0o700);
	let cookie_file = sprintf('%s/self.%d.%d.ck', RUN_DIR, self_pid(), rand_int(1000000));
	let res = null;
	try {
		let lg = self_login(base, cookie_file, account, password);
		if (!lg.ok) {
			res = { ok: false, error: lg.error, kicked: [] };
		} else {
			let list = fetch_online_list(base, cookie_file);
			if (!list.ok) {
				res = { ok: false, error: list.error, kicked: [] };
			} else {
				let kicked = [];
				let errors = [];
				for (let s in list.sessions) {
					if (!s.sessionid) continue;
					if (specific_sid) {
						if (s.sessionid != specific_sid) continue;
					} else {
						if (own_ip && s.ip == own_ip) continue;
						if (target_terminal && s.terminal && s.terminal != target_terminal) continue;
					}
					let kurl = sprintf('%s/dashboard/tooffline?t=0.%d&fldsessionid=%s&sessionid=%s',
						base, rand_int(999999), urlencode(s.sessionid), urlencode(s.sessionid));
					let kr = curl_self(cookie_file, { url: kurl, method: 'GET', referer: base + '/dashboard' });
					let kobj = parse_json_safe(kr.raw_out);
					let ok_flag = (kr.rc == 0) && (
						(kobj && (kobj.date == 'success' || to_str(kobj.result) == '1' || kobj.success == true || to_str(kobj.msg) == 'success')) ||
						match(to_str(kr.raw_out), /success|成功/i)
					);
					if (ok_flag) {
						push(kicked, s);
						log_msg('info', sprintf('自服务已踢出旧会话: %s (%s / %s)', s.ip, s.mac, s.terminal_raw || s.terminal));
					} else {
						push(errors, substr(trim(to_str(kr.raw_out)), 0, 120));
					}
				}
				res = { ok: true, kicked, errors, total_before: length(list.sessions) };
			}
		}
	} catch (e) {
		res = { ok: false, error: '自服务踢下线异常: ' + to_str(e), kicked: [] };
	}
	self_logout(base, cookie_file);
	return res;
}

export { query_online_sessions, kick_conflicting_sessions };
