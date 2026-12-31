#!/usr/bin/ucode
// Runtime behavior checks for the installed package.
// Run on the router: ucode /path/to/tests/test_runtime_behavior.uc
import { clamp_int, build_curl_config, curl_escape } from '/usr/lib/campusnet/common.uc';
import { is_valid_secret } from '/usr/lib/campusnet/vault.uc';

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
