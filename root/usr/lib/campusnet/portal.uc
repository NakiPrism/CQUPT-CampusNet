// Multi-protocol CQUPT Dr.COM client v2.1.0 (no node, no jsdom, no python).
// Supports:
//   1. portal_xor     : Dr.COM v4.5.2 :803/eportal/portal/login with encrypt=1 (XOR 0x29 + Base64) [default]
//   2. acsetting_post : Dr.COM ACSetting POST :801/eportal/?c=ACSetting&a=Login
//   3. portal_plain   : Dr.COM Portal JSONP GET :801/eportal/?c=Portal&a=login
// Safety:
//   - Credentials travel strictly via curl stdin config (`-K -`), never in process argv
//   - Pre-login v4ip check prevents authenticating the wrong interface on shared /17 subnets
import * as fs from 'fs';
import {
	to_str, b64_encode, b64_decode, xor_hex_encode, urlencode, full_account,
	normalize_mac_raw, is_valid_ipv4, is_safe_dev, parse_json_safe, exec_cmd,
	shell_quote, curl_escape, rand_int
} from './common.uc';

const MWAN3_WRAP_SO = '/lib/mwan3/libwrap_mwan3_sockopt.so.1.0';

function ua_string(terminal) {
	if (terminal == 'mobile') {
		return 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36';
	}
	return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
}

function unwrap_json(body) {
	if (type(body) != 'string') return null;
	let s = trim(body);
	if (!s) return null;
	if (substr(s, 0, 1) == '{' && substr(s, length(s) - 1, 1) == '}') {
		return parse_json_safe(s);
	}
	let p_open = index(s, '(');
	if (p_open <= 0 || !match(substr(s, 0, p_open), /^[A-Za-z_][A-Za-z0-9_]*$/)) return null;
	let end_pos = length(s);
	if (substr(s, end_pos - 1, 1) == ';') end_pos--;
	if (substr(s, end_pos - 1, 1) != ')') return null;
	return parse_json_safe(trim(substr(s, p_open + 1, end_pos - p_open - 2)));
}

function sanitize_hint(s) {
	let t = trim(to_str(s ?? ''));
	t = replace(t, /[\r\n\t]+/g, ' ');
	if (length(t) > 80) t = substr(t, 0, 80);
	return t;
}

function classify_result(obj) {
	if (!obj || type(obj) != 'object') return { code: 'unknown', retryable: true, msg: '异常响应' };
	let res = to_str(obj.result ?? '');
	if (res == '1' || res == 'ok') return { code: 'ok', retryable: false, msg: '认证成功' };

	let raw = trim(to_str(obj.msg ?? obj.message ?? ''));
	let decoded = b64_decode(raw);
	let readable = (decoded && length(decoded) > 0) ? decoded : raw;
	let text = raw + ' ' + readable;
	let hint = sanitize_hint(readable);
	let suffix = hint ? (' [' + hint + ']') : '';

	if (match(text, /已经在线|already online/i)) return { code: 'already_online', retryable: false, msg: '终端已在线' };
	if (match(text, /验证码|captcha/i)) return { code: 'captcha', retryable: false, msg: '门户要求验证码，已暂停自动认证' };
	if (match(text, /密码错误|账号或密码|用户名或密码|wrong password|invalid password|password error|账号不存在|用户不存在/i))
		return { code: 'auth_error', retryable: false, msg: '账号或密码错误，已暂停自动重连' + suffix };
	if (match(text, /欠费|余额不足|停机|冻结|禁用|黑名单|超限|最大在线|上限|终端数|设备数|达到上限|绑定|销户|过期|in use|exceed|locked|disabled|expired|limit|online.*full|simultaneous/i))
		return { code: 'account_error', retryable: false, msg: '账号状态异常或该终端名额已被其他设备占用' + suffix };
	if (match(text, /timeout|busy|超时|繁忙|系统错误/i))
		return { code: 'transient', retryable: true, msg: '认证服务器繁忙，稍后重试' + suffix };
	if (to_str(obj.ret_code ?? '') == '1')
		return { code: 'auth_error', retryable: false, msg: '认证被拒绝 (ret_code=1)' + suffix };
	if (to_str(obj.ret_code ?? '') == '2')
		return { code: 'already_online', retryable: false, msg: '终端已在线' };
	return { code: 'rejected', retryable: true, msg: '认证失败' + suffix };
}

function curl_request(opts) {
	let use_mwan_wrap = !!(opts.mwan3_bypass && opts.ip && is_valid_ipv4(opts.ip) &&
		is_safe_dev(opts.dev) && fs.stat(MWAN3_WRAP_SO));
	let lines = [
		'silent',
		'show-error',
		'noproxy = "*"',
		'max-time = ' + to_str(opts.timeout || 8),
		'request = "' + curl_escape(opts.method || 'GET') + '"',
		'url = "' + curl_escape(opts.url) + '"',
	];
	if (!use_mwan_wrap) push(lines, 'interface = "' + curl_escape(opts.dev) + '"');
	if (opts.referer) push(lines, 'header = "Referer: ' + curl_escape(opts.referer) + '"');
	if (opts.ua) push(lines, 'header = "User-Agent: ' + curl_escape(opts.ua) + '"');
	if (opts.content_type) push(lines, 'header = "Content-Type: ' + curl_escape(opts.content_type) + '"');
	if (opts.data != null) push(lines, 'data = "' + curl_escape(opts.data) + '"');
	if (opts.write_code) {
		push(lines, 'output = "/dev/null"');
		push(lines, 'write-out = "%{http_code} %{time_connect}"');
	}
	let cmd = use_mwan_wrap
		? sprintf('DEVICE=%s SRCIP=%s FWMARK=0x3f00 FAMILY=ipv4 LD_PRELOAD=%s curl -4 -K -',
			shell_quote(opts.dev), shell_quote(opts.ip), shell_quote(MWAN3_WRAP_SO))
		: 'curl -4 -K -';
	return exec_cmd(cmd, join('\n', lines) + '\n');
}

// Parse Dr.COM uid prefix to detect terminal type reported by portal when available:
// ",0,<user>" -> desktop, ",1,<user>" -> mobile
function parse_uid_info(raw_uid) {
	let s = trim(to_str(raw_uid ?? ''));
	let m = match(s, /^,([01]),(.+)$/);
	if (m) {
		return {
			uid: m[2],
			terminal: m[1] == '1' ? 'mobile' : 'desktop',
		};
	}
	return { uid: s, terminal: '' };
}

function build_portal_xor_url(globals, line, rt, secret, include_idx) {
	let portal = globals.portal;
	let port = globals.portal_port || 803;
	let dev_flag = line.terminal == 'mobile' ? '1' : '0';
	let term_type = line.terminal == 'mobile' ? '2' : '1';
	let acc = full_account(line.account, line.isp);
	let b64_acc = b64_encode(',' + dev_flag + ',' + acc);
	let b64_pw = b64_encode(secret);
	// Browser Dr.COM JS sends 000000000000 for wlan_user_mac
	let mac = '000000000000';
	let ua = ua_string(line.terminal);
	let rand = 1000 + rand_int(9000);

	let params = [
		'callback=' + xor_hex_encode('dr1003'),
		'login_method=' + xor_hex_encode('1'),
		'is_base64encode=' + xor_hex_encode('1'),
		'user_account=' + xor_hex_encode(b64_acc),
		'user_password=' + xor_hex_encode(b64_pw),
		'wlan_user_ip=' + xor_hex_encode(rt.ip),
		'wlan_user_ipv6=',
		'wlan_user_mac=' + xor_hex_encode(mac),
		'wlan_vlan_id=' + xor_hex_encode('0'),
		'wlan_ac_ip=',
		'wlan_ac_name=',
		'authex_enable=',
		'jsVersion=' + xor_hex_encode('4.5.2'),
		'uuid=',
		'terminal_type=' + xor_hex_encode(term_type),
		'lang=' + xor_hex_encode('zh-cn'),
		'user_agent=' + xor_hex_encode(ua),
		'enable_r3=' + xor_hex_encode('0'),
		'mac_type=' + xor_hex_encode('1'),
		'rcn=',
		'operate=' + xor_hex_encode('portal_login'),
		'business_type=' + xor_hex_encode('1'),
	];
	if (include_idx && globals.program_index) push(params, 'program_index=' + xor_hex_encode(globals.program_index));
	if (include_idx && globals.page_index) push(params, 'page_index=' + xor_hex_encode(globals.page_index));
	push(params, 'encrypt=1');
	push(params, 'v=' + to_str(rand));
	push(params, 'lang=zh');
	return sprintf('http://%s:%d/eportal/portal/login?%s', portal, port, join('&', params));
}

function check_status(globals, dev) {
	let url = sprintf('http://%s/drcom/chkstatus?callback=dr1002', globals.portal);
	let r = curl_request({
		dev,
		url,
		method: 'GET',
		timeout: globals.request_timeout || 8,
		referer: 'http://' + globals.portal + '/',
	});
	if (r.rc != 0 || !r.out) return { state: 'unreachable', uid: '', terminal: '', ip: '' };
	let obj = unwrap_json(r.out);
	if (!obj) return { state: 'invalid', uid: '', terminal: '', ip: '' };
	let res = to_str(obj.result ?? '');
	let ip = is_valid_ipv4(obj.v4ip) ? obj.v4ip : (is_valid_ipv4(obj.v46ip) ? obj.v46ip : '');
	if (res == '1') {
		let info = parse_uid_info(obj.uid);
		return { state: 'online', uid: info.uid, terminal: info.terminal, ip, time: obj.time || 0 };
	}
	if (res == '0') {
		return { state: 'offline', uid: '', terminal: '', ip };
	}
	return { state: 'invalid', uid: '', terminal: '', ip };
}

function probe_internet(globals, dev, ip) {
	let r = curl_request({
		dev,
		ip: ip || '',
		mwan3_bypass: true,
		url: globals.probe_url || 'http://connect.rom.miui.com/generate_204',
		method: 'GET',
		timeout: 5,
		write_code: true,
	});
	let parts = split(trim(r.out || ''), /[ \t]+/);
	let code = int(parts[0] || 0);
	let sec = parts[1] ? +parts[1] : 0;
	let rtt_ms = (code > 0 && sec > 0) ? int(sec * 1000 + 0.5) : 0;
	return { ok: code == 204, code, rtt_ms };
}

function login(globals, line, rt, secret) {
	// Guard against cross-interface misrouting on shared campus /17 subnet
	let pre = check_status(globals, rt.dev);
	if (pre.ip && pre.ip != rt.ip) {
		return { code: 'wrong_path', retryable: true, msg: sprintf('防串线拦截: 门户看到 %s ≠ 本口 %s', pre.ip, rt.ip) };
	}

	let proto = line.protocol || globals.auth_protocol || 'portal_xor';
	let ua = ua_string(line.terminal);
	let ref = 'http://' + globals.portal + '/';
	let r;

	if (proto == 'acsetting_post') {
		let r6 = line.terminal == 'mobile' ? '1' : '0';
		let acc = ',' + r6 + ',' + full_account(line.account, line.isp);
		let body = 'DDDDD=' + urlencode(acc) + '&upass=' + urlencode(secret) + '&0MKKey=123456&R6=' + r6;
		let url = sprintf('http://%s:%d/eportal/?c=ACSetting&a=Login&url=drappall', globals.portal, globals.logout_port || 801);
		r = curl_request({
			dev: rt.dev,
			url,
			method: 'POST',
			timeout: globals.request_timeout || 8,
			referer: ref,
			ua,
			content_type: 'application/x-www-form-urlencoded',
			data: body,
		});
		if (r.rc != 0 || !r.out) return { code: 'transport', retryable: true, msg: '连接 ACSetting 失败' };
		let obj = unwrap_json(r.out);
		if (obj) return classify_result(obj);
		if (match(r.out, /Dr\.COMWebLoginID_[13]\.htm|认证成功|登录成功/)) return { code: 'ok', retryable: false, msg: 'ACSetting 认证成功' };
		if (match(r.out, /密码错误|wrong password/i)) return { code: 'auth_error', retryable: false, msg: '账号或密码错误，已暂停自动重连' };
		if (match(r.out, /欠费|超限|最大在线|上限|终端数|设备数|禁用|冻结/)) return { code: 'account_error', retryable: false, msg: '账号状态异常或设备数达上限' };
		// Re-check official chkstatus to confirm whether ACSetting succeeded
		let post_chk = check_status(globals, rt.dev);
		if (post_chk.state == 'online') return { code: 'ok', retryable: false, msg: 'ACSetting 认证成功' };
		return { code: 'unconfirmed', retryable: true, msg: 'ACSetting 响应待确认' };
	}

	if (proto == 'portal_plain') {
		let dev_flag = line.terminal == 'mobile' ? '1' : '0';
		let acc = full_account(line.account, line.isp);
		let mac = normalize_mac_raw(rt.mac);
		let rand = 1000 + rand_int(9000);
		let url = sprintf(
			'http://%s:%d/eportal/?c=Portal&a=login&callback=dr1003&login_method=1&user_account=%s&user_password=%s&wlan_user_ip=%s&wlan_user_ipv6=&wlan_user_mac=%s&wlan_ac_ip=&wlan_ac_name=&jsVersion=3.3.3&v=%d',
			globals.portal, globals.logout_port || 801,
			urlencode(',' + dev_flag + ',' + acc), urlencode(secret),
			rt.ip, mac, rand
		);
		r = curl_request({ dev: rt.dev, url, method: 'GET', timeout: globals.request_timeout || 8, referer: ref, ua });
	// Use mobile page_index only for mobile terminal; also align Referer with :803/eportal/portal/index
	} else {
		let url = build_portal_xor_url(globals, line, rt, secret, line.terminal == 'mobile');
		let xor_ref = sprintf('http://%s:%d/eportal/portal/index', globals.portal, globals.portal_port || 803);
		r = curl_request({ dev: rt.dev, url, method: 'GET', timeout: globals.request_timeout || 8, referer: xor_ref, ua });
	}

	if (r.rc != 0 || !r.out) return { code: 'transport', retryable: true, msg: '连接认证门户失败' };
	let obj = unwrap_json(r.out);
	if (!obj) return { code: 'response_invalid', retryable: true, msg: '门户返回非 JSON 响应' };
	return classify_result(obj);
}

function logout(globals, rt) {
	let mac = normalize_mac_raw(rt.mac);
	let rand = 1000 + rand_int(9000);
	let port = globals.logout_port || 801;
	let ref = 'http://' + globals.portal + '/';
	let url = sprintf(
		'http://%s:%d/eportal/?c=Portal&a=logout&callback=dr1004&login_method=1&wlan_user_ip=%s&wlan_user_ipv6=&wlan_user_mac=%s&wlan_ac_ip=&wlan_ac_name=&jsVersion=3.3.3&v=%d',
		globals.portal, port, rt.ip, mac, rand
	);
	let r = curl_request({ dev: rt.dev, url, method: 'GET', timeout: globals.request_timeout || 8, referer: ref });
	if (r.rc == 0 && r.out) {
		let obj = unwrap_json(r.out);
		if (obj && (to_str(obj.result) == '1' || to_str(obj.result) == 'ok')) {
			return { ok: true, msg: '已注销' };
		}
	}
	let fallback = sprintf(
		'http://%s:%d/eportal/?c=ACSetting&a=Logout&ver=1.0&url=drappall&wlanuserip=%s&wlanuseripv6=&wlanacip=&wlanacname=&mac=%s',
		globals.portal, port, rt.ip, mac
	);
	let r2 = curl_request({ dev: rt.dev, url: fallback, method: 'GET', timeout: globals.request_timeout || 8, referer: ref });
	if (r2.rc == 0 && r2.out && match(r2.out, /注销|Logout|Dr\.COMWebLoginID/i)) {
		return { ok: true, msg: '已通过 ACSetting 注销' };
	}
	return { ok: false, msg: '注销失败或响应异常' };
}

export {
	unwrap_json, classify_result, parse_uid_info, build_portal_xor_url,
	check_status, probe_internet, login, logout
};
