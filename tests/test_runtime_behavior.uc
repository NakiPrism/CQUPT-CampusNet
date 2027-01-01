#!/usr/bin/ucode
// Runtime behavior checks for the installed package.
// Run on the router: ucode /path/to/tests/test_runtime_behavior.uc
import {
	clamp_int, build_curl_config, curl_escape, RUN_DIR,
	PORTAL_RULE_FILE, PORTAL_LOCK_NAME, PORTAL_HELPER_PID_FILE, portal_selection_expired
} from '/usr/lib/campusnet/common.uc';
import { is_valid_secret } from '/usr/lib/campusnet/vault.uc';
import { valid_int, validate_global_args, validate_line_metrics } from '/usr/lib/campusnet/validate.uc';
import { parse_mwan3_policy_text, parse_mwan3_policy_json } from '/usr/lib/campusnet/traffic.uc';

let failed = 0;
function check(name, cond) {
	if (cond) {
		print('PASS ' + name + '\n');
	} else {
		failed++;
		print('FAIL ' + name + '\n');
	}
}

check('clamp_negative', clamp_int('-5', 60, 10, 3600) == 10);
check('clamp_too_small', clamp_int('1', 60, 10, 3600) == 10);
check('clamp_too_large', clamp_int('99999', 60, 10, 3600) == 3600);
check('clamp_default_null', clamp_int(null, 60, 10, 3600) == 60);
check('clamp_default_empty', clamp_int('', 60, 10, 3600) == 60);
check('clamp_nan_default', clamp_int('abc', 60, 10, 3600) == 60);
check('clamp_jitter_zero', clamp_int('0', 12, 0, 120) == 0);

check('portal_rule_file_path', PORTAL_RULE_FILE == RUN_DIR + '/portal_select.json');
check('portal_lock_name', PORTAL_LOCK_NAME == 'portal_select');
check('portal_helper_pid_file', PORTAL_HELPER_PID_FILE == RUN_DIR + '/portal_cleanup.pid');
check('portal_expired_null', !portal_selection_expired(null));
check('portal_expired_missing', !portal_selection_expired({}));
check('portal_expired_zero', !portal_selection_expired({ expires: 0 }));
check('portal_expired_future', !portal_selection_expired({ expires: 200 }, 100));
check('portal_expired_boundary', portal_selection_expired({ expires: 100 }, 100));
check('portal_expired_past', portal_selection_expired({ expires: 99 }, 100));

check('valid_int_low_ok', valid_int('10', 10, 3600));
check('valid_int_high_ok', valid_int('3600', 10, 3600));
check('valid_int_below', !valid_int('9', 10, 3600));
check('valid_int_above', !valid_int('3601', 10, 3600));
check('valid_int_nan', !valid_int('abc', 0, 100));

let ga = {
	portal_port: '803',
	logout_port: '801',
	default_down_mbit: '50',
	default_up_mbit: '50',
	check_interval: '60',
	max_parallel: '4',
	jitter_max: '12',
	fail_threshold: '2',
	max_backoff: '300',
	auth_protocol: 'portal_xor',
	macvlan_mode: 'vepa',
	balance_mode: 'mwan3_native',
	cake_diffserv: 'diffserv4',
	cake_rtt: '30ms',
	portal: '192.168.200.2',
	self_service_url: 'https://202.202.32.120:8443/Self',
	base_iface: 'wan',
	base_device: '',
};
check('global_args_ok', validate_global_args(ga) == '');
check('global_interval_low', validate_global_args({ check_interval: '9' }) == '巡检周期需为 10–3600 之间的整数');
check('global_interval_high', validate_global_args({ check_interval: '3601' }) == '巡检周期需为 10–3600 之间的整数');
check('global_interval_nan', validate_global_args({ check_interval: 'abc' }) == '巡检周期需为 10–3600 之间的整数');
check('global_jitter_zero_ok', validate_global_args({ jitter_max: '0' }) == '');
check('global_max_parallel_bound', validate_global_args({ max_parallel: '8' }) == '');
check('global_max_parallel_bad', validate_global_args({ max_parallel: '9' }) == '并发探测线程数需为 1–8 之间的整数');
check('global_enum_bad', validate_global_args({ auth_protocol: 'foo' }) == '认证协议参数无效');
check('global_balance_bad', validate_global_args({ balance_mode: 'x' }) == '均衡模式参数无效');
check('global_portal_bad', validate_global_args({ portal: '999.1.1.1' }) == '认证门户 IP 无效');
check('global_url_bad', validate_global_args({ self_service_url: 'ftp://x' }) == '自服务系统地址需以 http:// 或 https:// 开头');
check('global_iface_bad', validate_global_args({ base_iface: 'wan bad' }) == '主 WAN 逻辑接口名无效');
check('global_device_bad', validate_global_args({ base_device: 'eth 1' }) == '主物理 WAN 设备名无效');
check('global_numeric_first', validate_global_args({ portal: 'bad', check_interval: '1' }) == '巡检周期需为 10–3600 之间的整数');
check('global_enum_before_addr', validate_global_args({ portal: 'bad', balance_mode: 'x' }) == '均衡模式参数无效');

check('line_metrics_ok', validate_line_metrics({ weight: '100', down_mbit: '0', up_mbit: '10000' }) == '');
check('line_metrics_empty_ok', validate_line_metrics({}) == '');
check('line_weight_low', validate_line_metrics({ weight: '0' }) == 'MWAN3 权重需为 1–100 之间的整数');
check('line_weight_high', validate_line_metrics({ weight: '101' }) == 'MWAN3 权重需为 1–100 之间的整数');
check('line_weight_nan', validate_line_metrics({ weight: 'abc' }) == 'MWAN3 权重需为 1–100 之间的整数');
check('line_down_high', validate_line_metrics({ down_mbit: '10001' }) == '下行 CAKE 带宽需为 0–10000 之间的整数（0 表示跟随全局默认）');
check('line_up_high', validate_line_metrics({ up_mbit: '10001' }) == '上行 CAKE 带宽需为 0–10000 之间的整数（0 表示跟随全局默认）');
check('line_metrics_order', validate_line_metrics({ weight: '0', down_mbit: '10001' }) == 'MWAN3 权重需为 1–100 之间的整数');

let policy_text = join('\n', [
	'chain mwan3_policy_balanced {',
	'    meta mark set meta mark | 0x3c00 comment "wan 7 3"',
	'    meta mark set meta mark | 0x0100 comment "vwan2 0 5"',
	'    meta mark set meta mark | 0x3d00 comment "badmark 2 2"',
	'    meta mark set meta mark | 0x3c00 comment "wan 9 9"',
	'    meta mark set meta mark | 0x3b00 comment "vwan3 4 4"',
	'    meta mark set meta mark | 0x3c01 comment "vwan4 2 2"',
	'}',
]);
let parsed_text = parse_mwan3_policy_text(policy_text, { wan: 5 });
check('policy_text_count', length(parsed_text) == 3);
check('policy_text_wan', parsed_text[0].iface == 'wan' && parsed_text[0].weight == 5 && parsed_text[0].mark == '0x3c00');
check('policy_text_vwan2', parsed_text[1].iface == 'vwan2' && parsed_text[1].weight == 1 && parsed_text[1].mark == '0x100');
check('policy_text_vwan3', parsed_text[2].iface == 'vwan3' && parsed_text[2].weight == 4 && parsed_text[2].mark == '0x3b00');
check('policy_text_empty', length(parse_mwan3_policy_text('', {})) == 0);

let policy_json = {
	nftables: [
		{ rule: { comment: 'wan 7 3', expr: [ { mangle: { value: { op: '|', left: 0x3c00, right: 0 } } } ] } },
		{ rule: { comment: 'vwan2 0 5', expr: [ { mangle: { value: [ 0, { nested: 0x100 } ] } } ] } },
		{ rule: { comment: 'badmark 2 2', expr: [ { mangle: { value: 0x3d00 } } ] } },
		{ rule: { comment: 'wan 9 9', expr: [ { mangle: { value: 0x3b00 } } ] } },
		{ rule: { comment: 'vwan3 4 4', expr: [ { mangle: { value: 0x3b00 } } ] } },
		{ rule: { comment: 'vwan4 2 2', expr: [ { mangle: { value: 0x3c01 } } ] } },
	],
};
let parsed_json = parse_mwan3_policy_json(policy_json, { wan: 5 });
check('policy_json_count', length(parsed_json) == 3);
check('policy_json_wan', parsed_json[0].iface == 'wan' && parsed_json[0].weight == 5 && parsed_json[0].mark == '0x3c00');
check('policy_json_vwan2', parsed_json[1].iface == 'vwan2' && parsed_json[1].weight == 1 && parsed_json[1].mark == '0x100');
check('policy_json_vwan3', parsed_json[2].iface == 'vwan3' && parsed_json[2].weight == 4 && parsed_json[2].mark == '0x3b00');
check('policy_json_string_count', length(parse_mwan3_policy_json(sprintf('%J', policy_json), { wan: 5 })) == 3);
let policy_parity = length(parsed_text) == length(parsed_json);
for (let i = 0; i < length(parsed_text) && policy_parity; i++) {
	policy_parity = parsed_text[i].iface == parsed_json[i].iface &&
		parsed_text[i].mark == parsed_json[i].mark &&
		parsed_text[i].weight == parsed_json[i].weight;
}
check('policy_text_json_parity', policy_parity);
check('policy_json_invalid', length(parse_mwan3_policy_json('not-json', {})) == 0);

check('secret_ok', is_valid_secret('abc123'));
check('secret_space_ok', is_valid_secret('a b'));
check('secret_empty', !is_valid_secret(''));
check('secret_control', !is_valid_secret('a\tb'));
let s128 = '';
for (let i = 0; i < 128; i++) s128 += 'x';
check('secret_128_ok', is_valid_secret(s128));
check('secret_129_bad', !is_valid_secret(s128 + 'x'));

check('curl_escape_quote_slash_newline', curl_escape('a"b\\c\nd') == 'a\\"b\\\\c d');

let cfg = build_curl_config({
	url: 'http://x/a"b\\c\nd',
	method: 'POST',
	data: 'a=1&b="x"',
	timeout: 9,
	interface: 'eth0',
	referer: 'http://r/"x"',
	ua: 'UA "q"',
	content_type: 'application/x-www-form-urlencoded',
	write_code: true,
});
check('curl_url_escaped', index(cfg, 'url = "http://x/a\\"b\\\\c d"') >= 0);
check('curl_data_escaped', index(cfg, 'data = "a=1&b=\\"x\\""') >= 0);
check('curl_method', index(cfg, 'request = "POST"') >= 0);
check('curl_timeout', index(cfg, 'max-time = 9') >= 0);
check('curl_interface', index(cfg, 'interface = "eth0"') >= 0);
check('curl_referer', index(cfg, 'header = "Referer: http://r/\\"x\\""') >= 0);
check('curl_ua', index(cfg, 'header = "User-Agent: UA \\"q\\""') >= 0);
check('curl_write_code', index(cfg, 'write-out = "%{http_code} %{time_connect}"') >= 0);

let self = build_curl_config({
	insecure: true,
	location: true,
	timeout: 10,
	cookie: '/tmp/a"b',
	url: 'https://self/',
	referer: 'https://self/login/',
	content_type: 'application/x-www-form-urlencoded',
	data: 'account=1&password=2',
});
check('self_insecure', index(self, '\ninsecure\n') >= 0);
check('self_location', index(self, '\nlocation\n') >= 0);
check('self_cookie', index(self, 'cookie = "/tmp/a\\"b"') >= 0);
check('self_cookie_jar', index(self, 'cookie-jar = "/tmp/a\\"b"') >= 0);
check('self_no_interface', index(self, 'interface =') < 0);
check('self_default_get', index(self, 'request = "GET"') >= 0);
check('self_missing_ua_ok', index(self, 'User-Agent:') < 0);

// /proc/<pid>/cmdline is NUL-separated: match() truncates at the first NUL while
// index() stays binary-safe, which is why the daemon identity checks use index().
let nul = chr(0);
let cmdline_like = '/usr/bin/ucode' + nul + '/usr/lib/campusnet/daemon.uc' + nul;
check('nul_index_finds_after_nul', index(cmdline_like, 'daemon.uc') >= 0);
check('nul_index_absent', index('/usr/bin/ucode' + nul + '/usr/libexec/rpcd/luci.campusnet' + nul, 'daemon.uc') < 0);
check('nul_match_truncates', !match(cmdline_like, /daemon\.uc/));
check('nul_index_needle', index('a' + nul + 'b', nul) == 1);
check('nul_index_needle_absent', index('abc', nul) < 0);

if (failed) {
	print('FAILED ' + failed + ' checks\n');
	exit(1);
}
print('ALL RUNTIME BEHAVIOR CHECKS PASSED\n');
