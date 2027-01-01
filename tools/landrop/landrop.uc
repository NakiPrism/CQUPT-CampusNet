#!/usr/bin/ucode
// landrop - Zero-dependency FileBrowser / LocalSend web replacement for OpenWrt 25.12
// Built with native ucode (`socket` + `fs`), streams uploads/downloads directly to disk.
// Usage: landrop.uc [bind_ip] [port] [share_root] [web_root]

import * as fs from 'fs';
import * as socket from 'socket';

const BIND_IP = ARGV[0] || '192.168.1.1';
const PORT = int(ARGV[1] || 8088);
const SHARE_ROOT = replace(ARGV[2] || '/mnt/mmcblk0p7/share', /\/+$/, '');
const WEB_ROOT = replace(ARGV[3] || '/usr/share/landrop', /\/+$/, '');
const CLIP_FILE = SHARE_ROOT + '/.landrop_clip.json';
const CHUNK_SIZE = 65536;
const MAX_CLIPS = 30;
const MAX_JSON_BODY = 1024 * 1024;
const CLIP_LOCK = SHARE_ROOT + '/.landrop_clip.lock';
// Whole-request deadlines: a client that keeps trickling bytes can otherwise hold
// one of the four workers indefinitely (per-socket timeouts only bound idle gaps).
const REQ_DEADLINE = 120;
const XFER_DEADLINE = 3600;
let conn_deadline = 0;

function ensure_dir(path) {
	if (!fs.stat(path)) {
		fs.mkdir(path, 0o755);
	}
}

function to_str(v) {
	if (type(v) == 'string') return v;
	return v == null ? '' : sprintf('%s', v);
}

function url_decode(s) {
	let str = replace(to_str(s), /\+/g, ' ');
	let out = '';
	let i = 0;
	let len = length(str);
	while (i < len) {
		let ch = substr(str, i, 1);
		if (ch == '%' && i + 2 < len) {
			let hx = substr(str, i + 1, 2);
			if (match(hx, /^[0-9A-Fa-f]{2}$/)) {
				out += chr(hex(hx));
				i += 3;
				continue;
			}
		}
		out += ch;
		i++;
	}
	return out;
}

function parse_query(qs) {
	let res = {};
	if (!qs) return res;
	for (let pair in split(qs, '&')) {
		if (!pair) continue;
		let idx = index(pair, '=');
		if (idx < 0) {
			res[url_decode(pair)] = '';
		} else {
			res[url_decode(substr(pair, 0, idx))] = url_decode(substr(pair, idx + 1));
		}
	}
	return res;
}

function parse_json_safe(s) {
	try {
		return json(s);
	} catch (e) {
		return null;
	}
}

function rand_hex(bytes) {
	let f = fs.open('/dev/urandom', 'r');
	if (!f) return to_str(time());
	let b = f.read(bytes || 4);
	f.close();
	if (!b) return to_str(time());
	let out = '';
	for (let i = 0; i < length(b); i++) out += sprintf('%02x', ord(b, i));
	return out;
}

function real_safe(path) {
	try {
		return fs.realpath(path);
	} catch (e) {
		return null;
	}
}

// True only when the existing prefix of `abs` (after resolving every symlink) stays inside
// SHARE_ROOT. Non-existent leaves are checked through their nearest existing parent.
function is_within_root(abs) {
	let root_real = real_safe(SHARE_ROOT) || SHARE_ROOT;
	let probe = abs;
	while (probe && length(probe) > 0) {
		let real = real_safe(probe);
		if (real != null) return real == root_real || index(real, root_real + '/') == 0;
		let slash = rindex(probe, '/');
		if (slash <= 0) return false;
		probe = substr(probe, 0, slash);
	}
	return false;
}

function sanitize_rel(rel) {
	let raw = to_str(rel || '');
	if (index(raw, chr(0)) >= 0) return null;
	raw = replace(raw, /\\/g, '/');
	let parts = split(raw, '/');
	let clean = [];
	for (let p in parts) {
		if (!p || p == '.') continue;
		if (p == '..') {
			if (length(clean) == 0) return null;
			pop(clean);
			continue;
		}
		push(clean, p);
	}
	return join('/', clean);
}

function resolve_safe(rel) {
	let clean = sanitize_rel(rel);
	if (clean == null) return null;
	let abs = clean ? (SHARE_ROOT + '/' + clean) : SHARE_ROOT;
	if (!is_within_root(abs)) return null;
	return { rel: clean, abs };
}

function clip_lock() {
	for (let i = 0; i < 100; i++) {
		if (fs.mkdir(CLIP_LOCK, 0o700)) return true;
		let st = fs.stat(CLIP_LOCK);
		if (st && (time() - (st.mtime || 0)) > 10) {
			fs.rmdir(CLIP_LOCK);
			continue;
		}
		sleep(20);
	}
	return false;
}

function clip_unlock() {
	fs.rmdir(CLIP_LOCK);
}

function guess_mime(name) {
	let n = lc(name || '');
	let m = match(n, /\.([a-z0-9]+)$/);
	let ext = m ? m[1] : '';
	switch (ext) {
		case 'html': case 'htm': return 'text/html; charset=utf-8';
		case 'css': return 'text/css; charset=utf-8';
		case 'js': case 'mjs': return 'application/javascript; charset=utf-8';
		case 'json': return 'application/json; charset=utf-8';
		case 'txt': case 'md': case 'log': case 'conf': case 'cfg':
		case 'ini': case 'sh': case 'py': case 'uc': case 'yaml':
		case 'yml': case 'xml': case 'csv': return 'text/plain; charset=utf-8';
		case 'svg': return 'image/svg+xml';
		case 'png': return 'image/png';
		case 'jpg': case 'jpeg': return 'image/jpeg';
		case 'gif': return 'image/gif';
		case 'webp': return 'image/webp';
		case 'bmp': return 'image/bmp';
		case 'ico': return 'image/x-icon';
		case 'pdf': return 'application/pdf';
		case 'mp4': case 'm4v': return 'video/mp4';
		case 'webm': return 'video/webm';
		case 'mov': return 'video/quicktime';
		case 'mkv': return 'video/x-matroska';
		case 'mp3': return 'audio/mpeg';
		case 'wav': return 'audio/wav';
		case 'ogg': return 'audio/ogg';
		case 'flac': return 'audio/flac';
		case 'm4a': return 'audio/mp4';
		case 'zip': return 'application/zip';
		case 'gz': case 'tgz': return 'application/gzip';
		case 'tar': return 'application/x-tar';
		case '7z': return 'application/x-7z-compressed';
		case 'apk': return 'application/vnd.android.package-archive';
		default: return 'application/octet-stream';
	}
}

function rfc5987_encode(name) {
	let hexchars = '0123456789ABCDEF';
	let out = '';
	let len = length(name);
	for (let i = 0; i < len; i++) {
		let ch = substr(name, i, 1);
		let b = ord(name, i);
		if (match(ch, /^[A-Za-z0-9._~-]$/)) {
			out += ch;
		} else {
			out += '%' + substr(hexchars, (b >> 4) & 0xf, 1) + substr(hexchars, b & 0xf, 1);
		}
	}
	return out;
}

function safe_send(sock, data) {
	// Never run binary payloads through to_str(): sprintf('%s') truncates at NUL bytes,
	// which silently corrupted every APK/binary download. Strings (file buffers) are
	// already length-aware in ucode and must be sent as-is.
	let s = type(data) == 'string' ? data : to_str(data);
	let total = length(s);
	let sent = 0;
	while (sent < total) {
		let chunk = sent == 0 ? s : substr(s, sent);
		let n = sock.send(chunk);
		if (n == null || n <= 0) return false;
		sent += n;
	}
	return true;
}

function send_response(sock, code, status, content_type, body, extra_headers) {
	let b = to_str(body || '');
	let hdr = sprintf(
		'HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: SAMEORIGIN\r\n%s\r\n',
		code, status, content_type, length(b), extra_headers || ''
	);
	safe_send(sock, hdr);
	if (length(b) > 0) safe_send(sock, b);
}

function send_json(sock, code, obj) {
	let status = code == 200 ? 'OK' : (code == 201 ? 'Created' : (code == 400 ? 'Bad Request' : (code == 403 ? 'Forbidden' : (code == 404 ? 'Not Found' : (code == 413 ? 'Payload Too Large' : (code == 500 ? 'Internal Server Error' : 'Error'))))));
	send_response(sock, code, status, 'application/json; charset=utf-8', sprintf('%J', obj));
}

function shell_quote(s) {
	return "'" + replace(to_str(s), /'/g, "'\\''") + "'";
}

function get_disk_info() {
	let p = fs.popen('df -k ' + shell_quote(SHARE_ROOT) + ' 2>/dev/null', 'r');
	let out = p ? p.read('all') : '';
	if (p) p.close();
	let lines = split(trim(out), '\n');
	if (length(lines) >= 2) {
		let cols = split(trim(lines[length(lines) - 1]), /[ \t]+/);
		if (length(cols) >= 5) {
			return {
				total_bytes: int(cols[1]) * 1024,
				used_bytes: int(cols[2]) * 1024,
				free_bytes: int(cols[3]) * 1024,
				use_pct: cols[4],
			};
		}
	}
	return { total_bytes: 0, used_bytes: 0, free_bytes: 0, use_pct: '0%' };
}

function read_clips() {
	let raw = fs.readfile(CLIP_FILE);
	let data = raw ? parse_json_safe(raw) : null;
	return type(data) == 'array' ? data : [];
}

function write_clips(clips) {
	let tmp = CLIP_FILE + '.tmp.' + rand_hex(4);
	fs.writefile(tmp, sprintf('%J\n', clips));
	fs.chmod(tmp, 0o600);
	fs.rename(tmp, CLIP_FILE);
}

function remove_recursive(abs_path) {
	let st = fs.lstat(abs_path);
	if (!st) return false;
	if (st.type == 'directory') {
		let entries = fs.lsdir(abs_path);
		if (type(entries) == 'array') {
			for (let e in entries) {
				if (e == '.' || e == '..') continue;
				remove_recursive(abs_path + '/' + e);
			}
		}
		return !!fs.rmdir(abs_path);
	}
	return !!fs.unlink(abs_path);
}

function read_http_request(sock) {
	let buf = '';
	let header_end = -1;
	while (length(buf) < 32768) {
		if (time() > conn_deadline) break;
		let chunk = sock.recv(8192);
		if (chunk == null || length(chunk) == 0) break;
		buf += chunk;
		header_end = index(buf, '\r\n\r\n');
		if (header_end >= 0) break;
	}
	if (header_end < 0) return null;

	let head = substr(buf, 0, header_end);
	let rest = substr(buf, header_end + 4);
	let lines = split(head, '\r\n');
	if (length(lines) == 0) return null;
	let reqline = split(lines[0], ' ');
	if (length(reqline) < 2) return null;

	let method = uc(reqline[0]);
	let raw_target = reqline[1];
	let qidx = index(raw_target, '?');
	let path = qidx >= 0 ? substr(raw_target, 0, qidx) : raw_target;
	let qs = qidx >= 0 ? substr(raw_target, qidx + 1) : '';
	let headers = {};
	for (let i = 1; i < length(lines); i++) {
		let cidx = index(lines[i], ':');
		if (cidx > 0) {
			headers[lc(trim(substr(lines[i], 0, cidx)))] = trim(substr(lines[i], cidx + 1));
		}
	}
	return {
		method,
		path: url_decode(path),
		query: parse_query(qs),
		headers,
		rest,
		content_length: int(headers['content-length'] || 0),
	};
}

function read_body_string(sock, req, max_bytes) {
	let len = req.content_length;
	if (len <= 0) return '';
	if (len > max_bytes) return null;
	let body = req.rest;
	while (length(body) < len) {
		if (time() > conn_deadline) break;
		let need = len - length(body);
		let chunk = sock.recv(need > CHUNK_SIZE ? CHUNK_SIZE : need);
		if (chunk == null || length(chunk) == 0) break;
		body += chunk;
	}
	return substr(body, 0, len);
}

function read_json_body(sock, req) {
	return parse_json_safe(read_body_string(sock, req, MAX_JSON_BODY) || '');
}

function unique_dest_path(dir_abs, filename, overwrite) {
	let raw_name = to_str(filename);
	// NUL cannot be stripped reliably (replace() is not binary-safe), so reject it.
	if (index(raw_name, chr(0)) >= 0) return null;
	let safe_name = replace(raw_name, /[\/\\]/g, '_');
	safe_name = trim(safe_name);
	if (!safe_name || safe_name == '.' || safe_name == '..' || substr(safe_name, 0, 9) == '.landrop_') {
		safe_name = 'upload_' + to_str(time()) + '_' + rand_hex(2);
	}
	let candidate = dir_abs + '/' + safe_name;
	if (overwrite || !fs.stat(candidate)) {
		return { name: safe_name, abs: candidate };
	}
	let m = match(safe_name, /^(.*?)(\.[^.\/]+)$/);
	let stem = m ? m[1] : safe_name;
	let ext = m ? m[2] : '';
	for (let i = 1; i <= 999; i++) {
		let alt = sprintf('%s (%d)%s', stem, i, ext);
		let p = dir_abs + '/' + alt;
		if (!fs.stat(p)) return { name: alt, abs: p };
	}
	return { name: stem + '_' + to_str(time()) + ext, abs: dir_abs + '/' + stem + '_' + to_str(time()) + ext };
}

// Parse a single byte range while preserving the original semantics: malformed
// syntax is ignored (full 200), while a syntactically valid but unsatisfiable
// or reversed range is reported as invalid (416).
function parse_byte_range(size, range_hdr) {
	let start = 0;
	let end = size > 0 ? size - 1 : 0;
	let partial = false;
	if (size > 0 && range_hdr) {
		let rm = match(range_hdr, /^bytes=([0-9]*)-([0-9]*)$/);
		if (rm) {
			if (rm[1] != '') start = int(rm[1]);
			if (rm[2] != '') end = int(rm[2]);
			if (rm[1] == '' && rm[2] != '') {
				start = size - int(rm[2]);
				if (start < 0) start = 0;
				end = size - 1;
			}
			if (end >= size) end = size - 1;
			if (start <= end && start < size) {
				partial = true;
			} else {
				return { invalid: true, start, end, partial: false };
			}
		}
	}
	return { invalid: false, start, end, partial };
}

function stream_file_body(sock, abs_path, start, content_len) {
	let f = fs.open(abs_path, 'r');
	if (!f) return;
	if (start > 0) f.seek(start);
	let remaining = content_len;
	while (remaining > 0) {
		if (time() > conn_deadline) break;
		let to_read = remaining > CHUNK_SIZE ? CHUNK_SIZE : remaining;
		let buf = f.read(to_read);
		if (buf == null || length(buf) == 0) break;
		if (!safe_send(sock, buf)) break;
		remaining -= length(buf);
	}
	f.close();
}

function handle_file_stream(sock, req, abs_path, download, safe_download) {
	let st = fs.stat(abs_path);
	if (!st || st.type != 'file') {
		send_json(sock, 404, { ok: false, error: '文件不存在' });
		return;
	}
	let size = st.size || 0;
	let slash = rindex(abs_path, '/');
	let fname = slash >= 0 ? substr(abs_path, slash + 1) : abs_path;
	let mime = guess_mime(fname);
	// `safe=1` forces a generic binary response with a harmless `.bin` suffix so mobile
	// browsers that block APK/EXE downloads from plain-HTTP pages let the file through.
	let safe = !!safe_download && !!download;
	let send_mime = safe ? 'application/octet-stream' : mime;

	let range = parse_byte_range(size, req.headers['range'] || '');
	if (range.invalid) {
		send_response(sock, 416, 'Range Not Satisfiable', 'text/plain', '', sprintf('Content-Range: bytes */%d\r\n', size));
		return;
	}
	let start = range.start;
	let end = range.end;
	let status_code = range.partial ? 206 : 200;
	let status_text = range.partial ? 'Partial Content' : 'OK';

	let content_len = size == 0 ? 0 : (end - start + 1);
	let extra = 'Accept-Ranges: bytes\r\n';
	if (!safe && (mime == 'text/html; charset=utf-8' || mime == 'image/svg+xml')) {
		// Uploaded documents are untrusted: render them sandboxed with no script execution,
		// so a preview can never call the LAN file APIs with this origin's privileges.
		extra += "Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:\r\n";
	}
	if (status_code == 206) {
		extra += sprintf('Content-Range: bytes %d-%d/%d\r\n', start, end, size);
	}
	if (download) {
		let dl_name = safe ? (fname + '.bin') : fname;
		extra += sprintf("Content-Disposition: attachment; filename=\"file\"; filename*=UTF-8''%s\r\n", rfc5987_encode(dl_name));
	}
	let hdr = sprintf(
		'HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n%s\r\n',
		status_code, status_text, send_mime, content_len, extra
	);
	if (!safe_send(sock, hdr)) return;
	if (req.method == 'HEAD' || content_len == 0) return;

	stream_file_body(sock, abs_path, start, content_len);
}

function handle_upload(sock, req) {
	try { sock.setopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, 30); } catch (e) {}
	let target = resolve_safe(req.query.path || '');
	if (!target) {
		send_json(sock, 400, { ok: false, error: '非法路径' });
		return;
	}
	let dst_dir = fs.stat(target.abs);
	if (!dst_dir || dst_dir.type != 'directory') {
		send_json(sock, 404, { ok: false, error: '目标目录不存在' });
		return;
	}
	let raw_name = req.query.name || req.headers['x-file-name'] || '';
	if (req.headers['x-file-name']) raw_name = url_decode(raw_name);
	let overwrite = req.query.overwrite == '1' || req.headers['x-overwrite'] == '1';
	let dest = unique_dest_path(target.abs, raw_name, overwrite);
	if (!dest) {
		send_json(sock, 400, { ok: false, error: '文件名包含非法字符' });
		return;
	}
	let tmp_path = target.abs + '/.landrop_part_' + to_str(time()) + '_' + rand_hex(4);

	let f = fs.open(tmp_path, 'w');
	if (!f) {
		send_json(sock, 500, { ok: false, error: '无法创建文件，请检查磁盘权限与空间' });
		return;
	}

	let total = req.content_length;
	let written = 0;
	let ok = true;
	if (length(req.rest) > 0) {
		let initial = total > 0 && length(req.rest) > total ? substr(req.rest, 0, total) : req.rest;
		let w = f.write(initial);
		if (w == null || w < 0) ok = false;
		else written += length(initial);
	}
	while (ok && (total == 0 || written < total)) {
		if (time() > conn_deadline) break;
		let need = total > 0 ? (total - written) : CHUNK_SIZE;
		let chunk = sock.recv(need > CHUNK_SIZE ? CHUNK_SIZE : need);
		if (chunk == null || length(chunk) == 0) break;
		let w = f.write(chunk);
		if (w == null || w < 0) { ok = false; break; }
		written += length(chunk);
	}
	f.close();

	if (!ok || (total > 0 && written != total)) {
		fs.unlink(tmp_path);
		send_json(sock, 400, { ok: false, error: '上传中断或写入失败', written, expected: total });
		return;
	}
	if (!fs.rename(tmp_path, dest.abs)) {
		fs.unlink(tmp_path);
		send_json(sock, 500, { ok: false, error: '保存文件失败' });
		return;
	}
	let rel_out = target.rel ? (target.rel + '/' + dest.name) : dest.name;
	send_json(sock, 200, { ok: true, name: dest.name, path: rel_out, size: written });
}

function handle_static(sock, req) {
	let p = req.path;
	if (p == '/favicon.ico') {
		send_response(sock, 204, 'No Content', 'image/x-icon', '');
		return;
	}

	if (p == '/' || p == '/index.html') {
		let html = fs.readfile(WEB_ROOT + '/index.html');
		if (!html) {
			send_response(sock, 404, 'Not Found', 'text/plain; charset=utf-8', 'index.html missing');
			return;
		}
		send_response(sock, 200, 'OK', 'text/html; charset=utf-8', html,
			"Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'\r\n");
		return;
	}

	if (p == '/app.js' && req.method == 'GET') {
		let js = fs.readfile(WEB_ROOT + '/app.js');
		if (!js) {
			send_response(sock, 404, 'Not Found', 'text/plain; charset=utf-8', 'app.js missing');
			return;
		}
		send_response(sock, 200, 'OK', 'application/javascript; charset=utf-8', js);
		return;
	}
}

function handle_info(sock) {
	let hostname = trim(fs.readfile('/proc/sys/kernel/hostname') || 'OpenWrt');
	send_json(sock, 200, {
		ok: true,
		hostname,
		share_root: SHARE_ROOT,
		bind: BIND_IP + ':' + to_str(PORT),
		disk: get_disk_info(),
	});
}

function handle_list(sock, req) {
	let target = resolve_safe(req.query.path || '');
	if (!target) {
		send_json(sock, 400, { ok: false, error: '非法路径' });
		return;
	}
	let dst = fs.stat(target.abs);
	if (!dst || dst.type != 'directory') {
		send_json(sock, 404, { ok: false, error: '目录不存在' });
		return;
	}
	let entries = fs.lsdir(target.abs) || [];
	let items = [];
	for (let name in entries) {
		if (name == '.' || name == '..' || substr(name, 0, 9) == '.landrop_') continue;
		let full = target.abs + '/' + name;
		let st = fs.lstat(full);
		if (!st) continue;
		let is_dir = st.type == 'directory';
		push(items, {
			name,
			path: target.rel ? (target.rel + '/' + name) : name,
			is_dir,
			size: is_dir ? 0 : (st.size || 0),
			mtime: st.mtime || 0,
			mime: is_dir ? 'directory' : guess_mime(name),
		});
	}
	sort(items, (a, b) => {
		if (a.is_dir != b.is_dir) return a.is_dir ? -1 : 1;
		let la = lc(a.name);
		let lb = lc(b.name);
		return la < lb ? -1 : (la > lb ? 1 : 0);
	});
	send_json(sock, 200, { ok: true, path: target.rel, items, disk: get_disk_info() });
}

function handle_download(sock, req, p) {
	let target = resolve_safe(req.query.path || '');
	if (!target || !target.rel) {
		send_json(sock, 400, { ok: false, error: '非法路径' });
		return;
	}
	handle_file_stream(sock, req, target.abs, p == '/api/download', p == '/api/download' && req.query.safe == '1');
}

function handle_mkdir(sock, req) {
	let body = read_json_body(sock, req);
	if (!body || !body.name) {
		send_json(sock, 400, { ok: false, error: '缺少目录名' });
		return;
	}
	let base = resolve_safe(body.path || '');
	let raw_name = to_str(body.name);
	let name = trim(replace(raw_name, /[\/\\]/g, ''));
	if (!base || index(raw_name, chr(0)) >= 0 || !name || name == '.' || name == '..' || substr(name, 0, 9) == '.landrop_') {
		send_json(sock, 400, { ok: false, error: '非法目录名' });
		return;
	}
	let full = base.abs + '/' + name;
	if (fs.stat(full)) {
		send_json(sock, 400, { ok: false, error: '同名文件或目录已存在' });
		return;
	}
	if (!fs.mkdir(full, 0o755)) {
		send_json(sock, 500, { ok: false, error: '创建目录失败' });
		return;
	}
	send_json(sock, 200, { ok: true, name });
}

function handle_rename(sock, req) {
	let body = read_json_body(sock, req);
	if (!body || !body.path || !body.new_name) {
		send_json(sock, 400, { ok: false, error: '参数缺失' });
		return;
	}
	let src = resolve_safe(body.path);
	let raw_new = to_str(body.new_name);
	let new_name = trim(replace(raw_new, /[\/\\]/g, ''));
	if (!src || !src.rel || index(raw_new, chr(0)) >= 0 || !new_name || new_name == '.' || new_name == '..' || substr(new_name, 0, 9) == '.landrop_') {
		send_json(sock, 400, { ok: false, error: '非法名称或路径' });
		return;
	}
	let slash = rindex(src.abs, '/');
	let parent = substr(src.abs, 0, slash);
	let dst = parent + '/' + new_name;
	if (fs.stat(dst)) {
		send_json(sock, 400, { ok: false, error: '目标名称已存在' });
		return;
	}
	if (!fs.rename(src.abs, dst)) {
		send_json(sock, 500, { ok: false, error: '重命名失败' });
		return;
	}
	send_json(sock, 200, { ok: true, new_name });
}

function handle_delete(sock, req) {
	let body = read_json_body(sock, req);
	if (!body || !body.path) {
		send_json(sock, 400, { ok: false, error: '缺少路径' });
		return;
	}
	let target = resolve_safe(body.path);
	if (!target || !target.rel) {
		send_json(sock, 400, { ok: false, error: '不能删除根目录' });
		return;
	}
	if (!remove_recursive(target.abs)) {
		send_json(sock, 500, { ok: false, error: '删除失败' });
		return;
	}
	send_json(sock, 200, { ok: true });
}

function handle_clip_get(sock) {
	send_json(sock, 200, { ok: true, items: read_clips() });
}

function handle_clip_post(sock, req) {
	let body = read_json_body(sock, req);
	if (!body) {
		send_json(sock, 400, { ok: false, error: '无效请求' });
		return;
	}
	// Only an owned lock is released below; lock contention returns before this point.
	if (!clip_lock()) {
		send_json(sock, 500, { ok: false, error: '快传记录繁忙，请稍后重试' });
		return;
	}
	let code = 200;
	let resp = null;
	try {
		let clips = read_clips();
		if (body.action == 'delete' && body.id != null) {
			let next = filter(clips, (c) => c.id != body.id);
			write_clips(next);
			resp = { ok: true, items: next };
		} else if (body.action == 'clear') {
			write_clips([]);
			resp = { ok: true, items: [] };
		} else {
			let text = to_str(body.text || '');
			if (!trim(text)) {
				code = 400;
				resp = { ok: false, error: '内容不能为空' };
			} else {
				let item = {
					id: sprintf('%d_%s', time(), rand_hex(3)),
					text: substr(text, 0, 65536),
					ts: time(),
					sender: req.headers['x-sender'] || '',
				};
				unshift(clips, item);
				if (length(clips) > MAX_CLIPS) clips = slice(clips, 0, MAX_CLIPS);
				write_clips(clips);
				resp = { ok: true, items: clips };
			}
		}
	} catch (e) {
		code = 500;
		resp = { ok: false, error: to_str(e) };
	}
	clip_unlock();
	send_json(sock, code, resp);
}

function handle_request(sock) {
	conn_deadline = time() + REQ_DEADLINE;
	let req = read_http_request(sock);
	if (!req) return;
	let p = req.path;
	if (p == '/api/upload' || p == '/api/raw' || p == '/api/download') conn_deadline = time() + XFER_DEADLINE;

	// Mutating requests must carry a custom header; cross-site browser pages cannot add it
	// without a CORS preflight, which this server never grants (CSRF protection).
	if (req.method == 'POST' && req.headers['x-landrop'] != '1') {
		send_json(sock, 403, { ok: false, error: '缺少 X-Landrop 请求头' });
		return;
	}

	if (p == '/favicon.ico' || p == '/' || p == '/index.html' || (p == '/app.js' && req.method == 'GET')) {
		handle_static(sock, req);
		return;
	}
	if (p == '/api/info' && req.method == 'GET') {
		handle_info(sock);
		return;
	}
	if (p == '/api/list' && req.method == 'GET') {
		handle_list(sock, req);
		return;
	}
	if ((p == '/api/raw' || p == '/api/download') && (req.method == 'GET' || req.method == 'HEAD')) {
		handle_download(sock, req, p);
		return;
	}
	if (p == '/api/upload' && req.method == 'POST') {
		handle_upload(sock, req);
		return;
	}
	if (p == '/api/mkdir' && req.method == 'POST') {
		handle_mkdir(sock, req);
		return;
	}
	if (p == '/api/rename' && req.method == 'POST') {
		handle_rename(sock, req);
		return;
	}
	if (p == '/api/delete' && req.method == 'POST') {
		handle_delete(sock, req);
		return;
	}
	if (p == '/api/clip' && req.method == 'GET') {
		handle_clip_get(sock);
		return;
	}
	if (p == '/api/clip' && req.method == 'POST') {
		handle_clip_post(sock, req);
		return;
	}

	send_json(sock, 404, { ok: false, error: 'Not Found' });
}

function cleanup_stale_parts_dir(dir, cutoff, depth) {
	if (depth > 8) return;
	let entries = fs.lsdir(dir);
	if (type(entries) != 'array') return;
	for (let name in entries) {
		if (name == '.' || name == '..') continue;
		let full = dir + '/' + name;
		let st = fs.lstat(full);
		if (!st) continue;
		if (st.type == 'directory') {
			cleanup_stale_parts_dir(full, cutoff, depth + 1);
		} else if (st.type == 'file' && substr(name, 0, 14) == '.landrop_part_' && (st.mtime || 0) < cutoff) {
			fs.unlink(full);
		}
	}
}

function cleanup_stale_parts(max_age_sec) {
	cleanup_stale_parts_dir(SHARE_ROOT, time() - (max_age_sec || 21600), 0);
}

ensure_dir(SHARE_ROOT);
cleanup_stale_parts(21600);

let server = socket.create(socket.AF_INET, socket.SOCK_STREAM);
if (!server) {
	warn(sprintf('landrop: failed to create socket (%s)\n', socket.error()));
	exit(1);
}
	server.setopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1);
	// Several procd workers share the port; the kernel load-balances incoming connections.
	server.setopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1);
if (!server.bind({ address: BIND_IP, port: PORT }) || !server.listen(32)) {
	warn(sprintf('landrop: failed to listen on %s:%d (%s)\n', BIND_IP, PORT, socket.error()));
	exit(1);
}
warn(sprintf('landrop sock=%J\n', server.sockname()));

warn(sprintf('landrop listening on http://%s:%d serving %s\n', BIND_IP, PORT, SHARE_ROOT));

while (true) {
	let client = server.accept();
	if (!client) continue;
	try {
		client.setopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, 5);
		client.setopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, 30);
	} catch (e0) {}
	try {
		handle_request(client);
	} catch (e) {
		try {
			send_json(client, 500, { ok: false, error: to_str(e) });
		} catch (e2) {}
	}
	try {
		client.close();
	} catch (e3) {}
}
