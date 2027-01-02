'use strict';
'require rpc';
'require ui';
'require baseclass';

// Shared helpers for the CampusNet LuCI views (overview / lines / settings).
// LuCI's loader resolves `view.campusnet.common` to this file, requires the
// module to return a class and hands the pages an instance (`cn`).
var OBJ = 'luci.campusnet';
var STYLE_ID = 'cn-shared-style';

var api = {
	status: rpc.declare({ object: OBJ, method: 'status' }),
	lines: rpc.declare({ object: OBJ, method: 'lines' }),
	logs: rpc.declare({ object: OBJ, method: 'logs' }),
	diagnose: rpc.declare({ object: OBJ, method: 'diagnose' }),
	diagBundle: rpc.declare({ object: OBJ, method: 'diag_bundle' }),
	importExisting: rpc.declare({ object: OBJ, method: 'import_existing' }),
	saveGlobal: rpc.declare({
		object: OBJ, method: 'save_global',
		params: ['portal', 'portal_port', 'logout_port', 'self_service_url', 'auto_kick_conflict',
			'auth_protocol', 'program_index', 'page_index',
			'base_iface', 'base_device', 'macvlan_mode', 'traffic_enabled', 'balance_mode', 'cake_enabled',
			'cake_diffserv', 'cake_rtt', 'ipv6_multiwan', 'default_down_mbit', 'default_up_mbit', 'check_interval', 'max_parallel',
			'auto_dhcp_recover', 'jitter_max', 'fail_threshold', 'max_backoff', 'require_https', 'enabled']
	}),
	applyBandwidthAll: rpc.declare({
		object: OBJ, method: 'apply_bandwidth_all',
		params: ['down_mbit', 'up_mbit']
	}),
	saveLine: rpc.declare({
		object: OBJ, method: 'save_line',
		params: ['iface', 'enabled', 'auto_reauth', 'owner', 'account', 'password', 'isp', 'terminal', 'protocol', 'mac', 'weight', 'down_mbit', 'up_mbit']
	}),
	lineAdd: rpc.declare({
		object: OBJ, method: 'line_add',
		params: ['owner', 'account', 'password', 'isp', 'terminal', 'mac', 'weight', 'down_mbit', 'up_mbit']
	}),
	lineDelete: rpc.declare({ object: OBJ, method: 'line_delete', params: ['iface'] }),
	pairSlot: rpc.declare({ object: OBJ, method: 'pair_slot', params: ['src_iface'] }),
	login: rpc.declare({ object: OBJ, method: 'login', params: ['iface'] }),
	logout: rpc.declare({ object: OBJ, method: 'logout', params: ['iface'] }),
	selfOnline: rpc.declare({ object: OBJ, method: 'self_online', params: ['iface'] }),
	kickSession: rpc.declare({ object: OBJ, method: 'kick_session', params: ['iface', 'sessionid'] }),
	kickAndLogin: rpc.declare({ object: OBJ, method: 'kick_and_login', params: ['iface'] }),
	pauseLine: rpc.declare({ object: OBJ, method: 'pause_line', params: ['iface', 'do_logout'] }),
	resumeLine: rpc.declare({ object: OBJ, method: 'resume_line', params: ['iface'] }),
	renewDhcp: rpc.declare({ object: OBJ, method: 'renew_dhcp', params: ['iface'] }),
	loginAll: rpc.declare({ object: OBJ, method: 'login_all' }),
	trafficSync: rpc.declare({ object: OBJ, method: 'traffic_sync' }),
	selectPortal: rpc.declare({ object: OBJ, method: 'select_portal', params: ['client', 'iface'] }),
	clearPortal: rpc.declare({ object: OBJ, method: 'clear_portal' })
};

var CSS = [
	'.cn-badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;line-height:1.45;color:#fff;font-weight:500;white-space:nowrap}',
	'.cn-badge-mobile{background:#6d28d9}',
	'.cn-badge-desktop{background:#0369a1}',
	'.cn-st-ok{background:#15803d}',
	'.cn-st-warn{background:#b45309}',
	'.cn-st-info{background:#1d4ed8}',
	'.cn-st-paused{background:#475569}',
	'.cn-st-err{background:#b91c1c}',
	'.cn-st-gray{background:#4b5563}',
	'.cn-muted{font-size:11px;opacity:.72}',
	'.cn-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:12px 0}',
	'.cn-card{padding:12px;margin:0}',
	'.cn-card-actions{display:flex;flex-direction:column;justify-content:space-between;gap:8px}',
	'.cn-card-label{font-size:12px;opacity:.72}',
	'.cn-card-value{font-size:20px;font-weight:600;font-variant-numeric:tabular-nums}',
	'.cn-card-value-lg{font-size:24px}',
	'.cn-card-value-sm{font-size:18px}',
	'.cn-actions{display:flex;gap:4px;flex-wrap:wrap;justify-content:flex-end}',
	'.cn-actions .btn{white-space:nowrap}',
	'.cn-inline{display:flex;gap:8px;flex-wrap:wrap;align-items:center}',
	'.cn-toolbar{margin:12px 0;display:flex;gap:8px;flex-wrap:wrap}',
	'.cn-pre{max-height:260px;overflow:auto;padding:10px 12px;background:#111;color:#ddd;border:1px solid rgba(128,128,128,.25);border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.55}',
	'.cn-pre-lg{max-height:360px}',
	'.cn-diag{padding:6px 10px;margin:4px 0;border-left:4px solid #d97706}',
	'.cn-diag-ok{border-left-color:#15803d}',
	'.cn-diag-box{margin-top:10px}',
	'.cn-section-bar{margin:12px 0}',
	'.cn-log-bar{margin-bottom:8px}',
	'.cn-check-group{display:inline-flex;gap:14px;align-items:center;flex-wrap:wrap}',
	'.cn-check-label{display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-weight:400}',
	'.cn-table-wrap{overflow-x:auto}',
	'.cn-table th,.cn-table td{text-align:left;vertical-align:middle}',
	'.cn-table th:last-child,.cn-table td:last-child:not([colspan]){text-align:right}',
	'.cn-table-left th:last-child,.cn-table-left td:last-child{text-align:left}',
	'.cn-num{font-variant-numeric:tabular-nums;white-space:nowrap}',
	'.cn-owner{margin-right:6px}',
	'.cn-uid{font-size:11px;margin-top:2px}',
	'.cn-uid-ok{color:#22c55e}',
	'.cn-uid-bad{color:#ef4444}',
	'.cn-warn-text{font-size:11px;color:#f59e0b;margin-top:2px}',
	'.cn-dirty{font-size:12px;margin-top:0;font-weight:500}',
	'.cn-err-text{font-size:12px;color:#ef4444}',
	'.cn-slot{display:inline-block;padding:2px 9px;margin:2px 6px 2px 0;border-radius:999px;font-size:12px;font-weight:500;color:#fff;background:#b45309;white-space:nowrap}',
	'.cn-slot-ok{background:#15803d}',
	'.cn-slot-free{background:#e5e7eb;color:#374151;margin-right:4px}',
	'.cn-btn-xs{padding:1px 7px;font-size:11px;margin-right:8px}',
	'.cn-busy{opacity:.6;cursor:progress}',
	'@media (max-width:720px){.cn-card-value,.cn-card-value-lg,.cn-card-value-sm{font-size:18px}.cn-table-wrap table{font-size:12px}}'
].join('\n');

// Inject the shared stylesheet once per page.
function init() {
	if (document.getElementById(STYLE_ID)) return;
	var el = document.createElement('style');
	el.id = STYLE_ID;
	el.textContent = CSS;
	(document.head || document.documentElement).appendChild(el);
}

function fmtBytes(n) {
	if (!n) return '0 B';
	var units = ['B', 'KB', 'MB', 'GB', 'TB'];
	var i = 0;
	while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
	return n.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
}

function fmtRate(mbps) {
	var v = Number(mbps || 0);
	if (v < 0.01) return '0.0M';
	return v.toFixed(v >= 10 ? 1 : 2) + 'M';
}

function fmtUptime(sec) {
	var s = parseInt(sec || 0, 10);
	if (!s || s < 60) return s > 0 ? (s + 's') : '—';
	var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
	if (d > 0) return d + 'd ' + h + 'h';
	if (h > 0) return h + 'h ' + m + 'm';
	return m + 'm';
}

var STATUS_MAP = {
	online: ['cn-st-ok', '在线'],
	online_no_net: ['cn-st-warn', '在线(无外网)'],
	confirming: ['cn-st-warn', '确认中'],
	scheduled: ['cn-st-info', '错峰排队'],
	signing: ['cn-st-info', '认证中'],
	paused: ['cn-st-paused', '已暂停'],
	wrong_path: ['cn-st-warn', '防串线拦截'],
	auth_error: ['cn-st-err', '密码错误'],
	account_error: ['cn-st-err', '账号异常'],
	captcha: ['cn-st-err', '需验证码'],
	no_credentials: ['cn-st-gray', '未配凭据'],
	not_ready: ['cn-st-gray', '未就绪'],
	offline: ['cn-st-err', '离线']
};

function statusBadge(st) {
	var it = STATUS_MAP[st] || ['cn-st-gray', st || '未知'];
	return E('span', { class: 'cn-badge ' + it[0] }, it[1]);
}

function terminalBadge(term) {
	return term === 'mobile'
		? E('span', { class: 'cn-badge cn-badge-mobile' }, '📱 手机')
		: E('span', { class: 'cn-badge cn-badge-desktop' }, '💻 电脑');
}

function notify(msg, kind) {
	ui.addNotification(null, E('p', msg), kind || 'info');
}

// Backend replies use `ok: false` (optionally with `error`) to signal failure.
function isOk(r) {
	return !!(r && r.ok !== false && !r.error);
}

function notifyResult(r, okMsg, failMsg) {
	if (isOk(r)) {
		if (okMsg) notify(typeof okMsg === 'function' ? okMsg(r) : okMsg);
		return true;
	}
	notify((r && (r.error || r.msg)) || failMsg || '操作失败', 'error');
	return false;
}

function isIPv4(s) {
	var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s == null ? '' : s).trim());
	if (!m) return false;
	for (var i = 1; i <= 4; i++) if (Number(m[i]) > 255) return false;
	return true;
}

// Integer range check shared by the line and settings forms (mirrors rpcd valid_int).
function intError(label, value, lo, hi) {
	var s = String(value == null ? '' : value).trim();
	var msg = label + '需为 ' + lo + '–' + hi + ' 之间的整数';
	if (!/^\d+$/.test(s)) return msg;
	var n = Number(s);
	return (n < lo || n > hi) ? msg : '';
}

// Replace an element's children (strings become text nodes); used for
// incremental updates so untouched nodes (e.g. action buttons) stay alive.
function fill(el, nodes) {
	el.innerHTML = '';
	(Array.isArray(nodes) ? nodes : [nodes]).forEach(function (n) {
		if (n == null || n === false) return;
		el.appendChild(typeof n === 'string' ? document.createTextNode(n) : n);
	});
}

function setText(el, text) {
	text = String(text);
	if (el.textContent !== text) el.textContent = text;
}

// Run an RPC with a disabled button while it is in flight and one graded
// notification for the outcome (success / backend error / transport error).
function run(btn, promise, opts) {
	opts = opts || {};
	if (btn) {
		btn.disabled = true;
		btn.classList.add('cn-busy');
	}
	var restore = function () {
		if (btn) {
			btn.disabled = false;
			btn.classList.remove('cn-busy');
		}
	};
	return Promise.resolve(promise).then(function (r) {
		restore();
		notifyResult(r, opts.ok, opts.fail);
		return r;
	}, function (e) {
		restore();
		notify((opts.fail || '操作失败') + '：' + ((e && e.message) || e), 'error');
	});
}

// Label + control + optional description and inline error node.
function field(label, el, desc, err) {
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title' }, label),
		E('div', { class: 'cbi-value-field' }, [el, desc ? E('div', { class: 'cbi-value-description' }, desc) : '', err || ''])
	]);
}

function makeInput(type, val, placeholder) {
	return E('input', { type: type, class: 'cbi-input-text', value: val ?? '', placeholder: placeholder || '' });
}

function copyText(text) {
	if (navigator.clipboard && window.isSecureContext) {
		return navigator.clipboard.writeText(text);
	}
	return new Promise(function (resolve, reject) {
		try {
			var ta = document.createElement('textarea');
			ta.value = text;
			ta.setAttribute('readonly', '');
			ta.style.position = 'fixed';
			ta.style.opacity = '0';
			document.body.appendChild(ta);
			ta.select();
			var ok = document.execCommand && document.execCommand('copy');
			document.body.removeChild(ta);
			if (ok) resolve();
			else reject(new Error('copy failed'));
		} catch (e) {
			reject(e);
		}
	});
}

function makeSelect(options, selected) {
	return E('select', { class: 'cbi-input-select' }, options.map(function (o) {
		return E('option', { value: o[0], selected: String(o[0]) === String(selected) ? '' : null }, o[1]);
	}));
}

// Modal confirmation (replaces native confirm(), which blocks the UI thread and
// cannot be styled). Resolves to true when confirmed, false when cancelled.
function confirmDialog(title, message, okLabel) {
	return new Promise(function (resolve) {
		var settle = function (v) {
			ui.hideModal();
			resolve(v);
		};
		ui.showModal(title, [
			E('p', {}, message),
			E('div', { class: 'right' }, [
				E('button', { class: 'btn', click: function () { settle(false); } }, '取消'),
				' ',
				E('button', { class: 'btn cbi-button-action', click: function () { settle(true); } }, okLabel || '确定')
			])
		]);
	});
}

return baseclass.extend({
	api: api,
	init: init,
	fmtBytes: fmtBytes,
	fmtRate: fmtRate,
	fmtUptime: fmtUptime,
	terminalBadge: terminalBadge,
	statusBadge: statusBadge,
	notify: notify,
	isOk: isOk,
	notifyResult: notifyResult,
	run: run,
	isIPv4: isIPv4,
	intError: intError,
	fill: fill,
	setText: setText,
	copyText: copyText,
	field: field,
	makeInput: makeInput,
	makeSelect: makeSelect,
	confirmDialog: confirmDialog
});
