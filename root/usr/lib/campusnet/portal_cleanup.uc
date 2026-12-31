#!/usr/bin/ucode
// Fallback expiry cleaner for the temporary pref 951 portal policy rule.
// Spawned detached by rpcd select_portal() right after the selection is persisted.
// It waits until the recorded expiry, then under the shared portal_select lock
// verifies that the token still matches before removing the rule and the file.
// This keeps expiry working even if the campusnet daemon is stopped or crashed,
// while an old helper can never delete a newer selection.
import * as fs from 'fs';
import {
	RUN_DIR, parse_json_safe, to_str, self_pid, delete_portal_rule, try_lock, release_lock, log_msg
} from '/usr/lib/campusnet/common.uc';

const PORTAL_RULE_FILE = RUN_DIR + '/portal_select.json';
const PORTAL_LOCK_NAME = 'portal_select';
const PORTAL_HELPER_PID_FILE = RUN_DIR + '/portal_cleanup.pid';

let token = ARGV[0] || '';
if (!token) exit(0);

function read_selection() {
	return parse_json_safe(fs.readfile(PORTAL_RULE_FILE) || '');
}

function remove_pidfile() {
	let raw = trim(fs.readfile(PORTAL_HELPER_PID_FILE) || '');
	if (raw == to_str(self_pid())) fs.unlink(PORTAL_HELPER_PID_FILE);
}

// Wait until the persisted expiry. Re-read periodically so a replaced or
// cleared selection lets the old helper exit instead of removing the new one.
function wait_until_expiry() {
	for (let i = 0; i < 240; i++) {
		let s = read_selection();
		if (!s || s.token != token) return null;
		let now = time();
		let exp = int(s.expires || 0);
		if (!exp || now >= exp) return s;
		let wait_sec = exp - now;
		if (wait_sec > 30) wait_sec = 30;
		if (wait_sec < 1) wait_sec = 1;
		sleep(wait_sec * 1000);
	}
	return read_selection();
}

let s = wait_until_expiry();
if (!s || s.token != token) {
	remove_pidfile();
	exit(0);
}

let lk = null;
for (let i = 0; i < 100 && !lk; i++) {
	lk = try_lock(PORTAL_LOCK_NAME);
	if (!lk) sleep(50);
}
if (!lk) {
	remove_pidfile();
	exit(1);
}

let removed = false;
try {
	s = read_selection();
	if (s && s.token == token && s.expires && time() >= s.expires) {
		if (delete_portal_rule()) {
			fs.unlink(PORTAL_RULE_FILE);
			removed = true;
		} else {
			log_msg('warn', '临时门户选路到期但删除 pref 951 规则失败，保留追踪文件');
		}
	}
} catch (e) {
	log_msg('warn', '临时门户选路后台清理异常: ' + to_str(e));
}
release_lock(lk);
if (removed) log_msg('info', '临时门户选路已到期并自动清理');
remove_pidfile();
