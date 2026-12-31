// Write-only credential vault. Uses openssl AES-256-CBC PBKDF2 when available,
// otherwise isolated 0600 file under /etc/campusnet/secrets (0700).
// Passwords are NEVER returned to the LuCI frontend.
import * as fs from 'fs';
import { PRIVATE_DIR, SECRET_DIR, ensure_dir, exec_cmd, shell_quote, is_safe_iface } from './common.uc';

const MASTER_KEY = PRIVATE_DIR + '/master.key';

let openssl_cached = null;

function has_openssl() {
	if (openssl_cached != null) return openssl_cached;
	openssl_cached = !!(fs.stat('/usr/bin/openssl') || exec_cmd('command -v openssl').rc == 0);
	return openssl_cached;
}

function ensure_key() {
	ensure_dir(PRIVATE_DIR, 0o700);
	ensure_dir(SECRET_DIR, 0o700);
	if (!fs.stat(MASTER_KEY)) {
		let r = exec_cmd('openssl rand -hex 32');
		if (r.rc == 0 && length(r.out) >= 32) {
			fs.writefile(MASTER_KEY, r.out + '\n');
			fs.chmod(MASTER_KEY, 0o600);
		}
	}
}

function is_valid_secret(secret) {
	if (type(secret) != 'string' || length(secret) == 0 || length(secret) > 128) return false;
	for (let i = 0; i < length(secret); i++) {
		if (ord(secret, i) < 32) return false;
	}
	return true;
}

function set_secret(iface, secret) {
	if (!is_safe_iface(iface)) return false;
	if (!is_valid_secret(secret)) return false;
	ensure_dir(PRIVATE_DIR, 0o700);
	ensure_dir(SECRET_DIR, 0o700);
	let enc_path = SECRET_DIR + '/' + iface + '.enc';
	let raw_path = SECRET_DIR + '/' + iface + '.raw';
	if (has_openssl()) {
		ensure_key();
		if (fs.stat(MASTER_KEY)) {
			let r = exec_cmd(
				'openssl enc -aes-256-cbc -pbkdf2 -salt -base64 -A -pass file:' +
				shell_quote(MASTER_KEY) + ' -out ' + shell_quote(enc_path + '.tmp'),
				secret
			);
			if (r.rc == 0) {
				fs.chmod(enc_path + '.tmp', 0o600);
				fs.rename(enc_path + '.tmp', enc_path);
				fs.unlink(raw_path);
				return true;
			}
			fs.unlink(enc_path + '.tmp');
		}
	}
	fs.writefile(raw_path + '.tmp', secret);
	fs.chmod(raw_path + '.tmp', 0o600);
	fs.rename(raw_path + '.tmp', raw_path);
	fs.unlink(enc_path);
	return true;
}

function get_secret(iface) {
	if (!is_safe_iface(iface)) return null;
	let enc_path = SECRET_DIR + '/' + iface + '.enc';
	let raw_path = SECRET_DIR + '/' + iface + '.raw';
	if (fs.stat(enc_path) && has_openssl() && fs.stat(MASTER_KEY)) {
		let r = exec_cmd(
			'openssl enc -d -aes-256-cbc -pbkdf2 -base64 -A -pass file:' +
			shell_quote(MASTER_KEY) + ' -in ' + shell_quote(enc_path)
		);
		if (r.rc == 0 && length(r.raw_out) > 0) return r.raw_out;
	}
	if (fs.stat(raw_path)) {
		let v = fs.readfile(raw_path);
		if (v && length(v) > 0) return v;
	}
	return null;
}

function has_secret(iface) {
	if (!is_safe_iface(iface)) return false;
	return !!(fs.stat(SECRET_DIR + '/' + iface + '.enc') || fs.stat(SECRET_DIR + '/' + iface + '.raw'));
}

function delete_secret(iface) {
	if (!is_safe_iface(iface)) return;
	fs.unlink(SECRET_DIR + '/' + iface + '.enc');
	fs.unlink(SECRET_DIR + '/' + iface + '.raw');
}

// Server-side secret copy for 1-click pairing of a person's desktop/mobile slot (never exposed to UI).
function copy_secret(src_iface, dst_iface) {
	if (!is_safe_iface(src_iface) || !is_safe_iface(dst_iface)) return false;
	for (let ext in [ '.enc', '.raw' ]) {
		let src = SECRET_DIR + '/' + src_iface + ext;
		if (fs.stat(src)) {
			let data = fs.readfile(src);
			if (data != null && length(data) > 0) {
				let dst = SECRET_DIR + '/' + dst_iface + ext;
				fs.writefile(dst + '.tmp', data);
				fs.chmod(dst + '.tmp', 0o600);
				fs.rename(dst + '.tmp', dst);
				fs.unlink(SECRET_DIR + '/' + dst_iface + (ext == '.enc' ? '.raw' : '.enc'));
				return true;
			}
		}
	}
	return false;
}

export { is_valid_secret, set_secret, get_secret, has_secret, delete_secret, copy_secret };
