'use strict';
// Frontend smoke test: emulates the LuCI module loader
// (function(window, document, L, ...deps) { source }), loads view/campusnet/common.js
// and the three views, and renders them with stub data to catch module-shape,
// rendering, validation and local-refresh regressions.
// Run: node tests/frontend_smoke.js   (also invoked by tests/test_project.py)
const fs = require('fs');
const path = require('path');

const dir = path.resolve(__dirname, '..', 'root', 'www', 'luci-static', 'resources', 'view', 'campusnet');
let failures = 0;
function check(name, cond, extra) {
	if (cond) console.log('PASS ' + name);
	else { failures++; console.log('FAIL ' + name + (extra ? ' -> ' + extra : '')); }
}

// ---------- LuCI-like class ----------
function Class() {}
Class.extend = function (props) {
	function C() {}
	C.prototype = Object.create(this.prototype);
	C.prototype.constructor = C;
	for (const k of Object.keys(props || {})) {
		Object.defineProperty(C.prototype, k, { value: props[k], writable: true });
	}
	Object.assign(C, this);
	C.extend = this.extend;
	return C;
};

// ---------- stubs ----------
const notes = [];
const modals = [];
const polls = [];
const calls = [];
const styles = {};
let hidden = 0;
let reloads = 0;
let execCommandResult = true;
const tick = function () { return new Promise(function (r) { setTimeout(r, 0); }); };
// Invoke every listener registered on a stub node for `name`.
function fire(node, name) {
	const hs = (node._l && node._l[name]) || [];
	hs.forEach(function (h) { h(); });
}
// Confirm dialog (cn.confirmDialog) helpers: content = [message, [cancel, ' ', ok]].
const lastModal = function () { return modals[modals.length - 1]; };
const dialogOk = function () { const b = lastModal().content[1].children[2]; b.attrs.click({ currentTarget: b }); };
const dialogCancel = function () { const b = lastModal().content[1].children[0]; b.attrs.click({ currentTarget: b }); };

const documentStub = {
	getElementById: function (id) { return styles[id] || null; },
	createElement: function (tag) {
		return {
			tag: tag, id: '', textContent: '', value: '', style: {},
			setAttribute: function (k, v) { this[k] = v; },
			select: function () {},
			appendChild: appendChild,
			removeChild: function (c) { var i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); }
		};
	},
	createTextNode: function (t) { return { tag: '#text', text: t }; },
	execCommand: function () { return execCommandResult; },
	body: {
		children: [],
		appendChild: appendChild,
		removeChild: function (c) { var i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); }
	},
	head: { appendChild: function (el) { styles[el.id] = el; } },
	documentElement: { appendChild: function (el) { styles[el.id] = el; } }
};
const windowStub = {
	location: { protocol: 'https:', reload: function () { reloads++; } },
	setTimeout: setTimeout,
	isSecureContext: false,
	addEventListener: function (name, fn) { (this._l = this._l || {})[name] = (this._l[name] || []).concat([fn]); }
};
const L = { bind: function (fn, self) { return fn.bind(self); } };

const rpc = {
	declare: function (spec) {
		const f = function () {
			calls.push({ method: spec.method, args: Array.prototype.slice.call(arguments) });
			if (globalThis.__rejectRpc) return Promise.reject(new Error('network down'));
			if (globalThis.__nextRpcResponse) {
				const r = globalThis.__nextRpcResponse;
				globalThis.__nextRpcResponse = null;
				return Promise.resolve(r);
			}
			if ((spec.method === 'lines' || spec.method === 'status') && globalThis.__linesResponse) {
				return Promise.resolve(globalThis.__linesResponse);
			}
			return Promise.resolve({ ok: true, iface: 'vwan9', dev: 'veth8', imported: [], count: 0, sessions: [], items: [], logs: [] });
		};
		f.spec = spec;
		return f;
	}
};
const ui = {
	addNotification: function (title, content, kind) { notes.push({ kind: kind || null, text: textOf(content) }); },
	showModal: function (title, content) { modals.push({ title: title, content: content }); },
	hideModal: function () { hidden++; }
};
const baseclass = Class.extend({});
const view = { extend: function (props) { function V() {} V.prototype = props; return V; } };
const poll = { add: function (fn, sec) { polls.push({ fn: fn, sec: sec }); } };

// Mirrors LuCI dom.create(): a non-object (or array) second argument is the
// children list, not an attribute map.
function E(tag, attrs, children) {
	if (attrs !== null && (typeof attrs !== 'object' || Array.isArray(attrs))) {
		children = attrs;
		attrs = null;
	}
	if (Array.isArray(tag)) return { tag: 'frag', attrs: {}, children: tag, appendChild: appendChild, innerHTML: '' };
	const node = {
		tag: tag, attrs: attrs || {}, children: [], appendChild: appendChild, innerHTML: '', style: {}, textContent: '',
		classList: { c: null, add: function (c) { this.c = c; }, remove: function (c) { this.c = null; } },
		addEventListener: function (name, fn) { (this._l = this._l || {})[name] = (this._l[name] || []).concat([fn]); }
	};
	// Real DOM exposes attributes as properties (input.value, button.click, ...).
	Object.assign(node, attrs || {});
	// DOM input.value is always a string.
	if (node.tag === 'input' && node.value != null) node.value = String(node.value);
	// A present `checked` attribute makes the DOM checkbox checked.
	if (node.tag === 'input' && node.attrs && 'checked' in node.attrs) node.checked = true;
	if (children !== undefined && children !== null) node.children = Array.isArray(children) ? children : [children];
	// DOM select.value reflects the selected option (first one by default).
	if (node.tag === 'select') {
		const opts = node.children.filter(function (c) { return c && c.tag === 'option'; });
		const sel = opts.filter(function (o) { return o.selected === '' || (o.attrs && o.attrs.selected === ''); })[0];
		node.value = sel ? sel.value : (opts[0] ? opts[0].value : '');
	}
	return node;
}
function appendChild(c) { this.children.push(c); return c; }
function textOf(n) {
	if (n == null) return '';
	if (typeof n === 'string') return n;
	if (Array.isArray(n.children) && n.children.length) return n.children.map(textOf).join('');
	if (typeof n.textContent === 'string' && n.textContent) return n.textContent;
	if (typeof n.text === 'string') return n.text;
	return String(n);
}
globalThis.E = E;
globalThis._ = function (s) { return s; };
globalThis.confirm = function () { return false; };
globalThis.prompt = function () { return null; };

// ---------- loader ----------
function loadModule(file, deps) {
	const src = fs.readFileSync(path.join(dir, file), 'utf8');
	const names = [], vals = [];
	let rest = src;
	for (;;) {
		const m = rest.match(/^\s*'(require\s+\S+(?:\s+as\s+\S+)?|use\s+strict)'\s*;\s*/);
		if (!m) break;
		const d = m[1];
		if (d.indexOf('require') === 0) {
			const mm = d.match(/^require\s+(\S+)(?:\s+as\s+(\S+))?$/);
			const dep = mm[1], as = mm[2] || mm[1].replace(/[^A-Za-z0-9_]/g, '_');
			if (!(dep in deps)) throw new Error(file + ': unknown dependency ' + dep);
			names.push(as); vals.push(deps[dep]);
		}
		rest = rest.slice(m[0].length);
	}
	const fn = new Function('window', 'document', 'L', ...names, rest);
	return fn(windowStub, documentStub, L, ...vals);
}

// ---------- common.js ----------
const CommonClass = loadModule('common.js', { rpc: rpc, ui: ui, baseclass: baseclass });
check('common returns a class', typeof CommonClass === 'function');
const cn = new CommonClass();
const members = ['api', 'init', 'fmtBytes', 'fmtRate', 'fmtUptime', 'terminalBadge', 'statusBadge', 'notify', 'isOk', 'notifyResult', 'run', 'field', 'makeInput', 'makeSelect', 'copyText', 'confirmDialog'];
for (const m of members) check('common member ' + m, typeof cn[m] !== 'undefined');
const methods = ['status', 'lines', 'logs', 'diagnose', 'diag_bundle', 'import_existing', 'save_global', 'apply_bandwidth_all', 'save_line', 'line_add', 'line_delete', 'pair_slot', 'login', 'logout', 'self_online', 'kick_session', 'kick_and_login', 'pause_line', 'resume_line', 'renew_dhcp', 'login_all', 'traffic_sync', 'select_portal', 'clear_portal'];
const apiMethods = Object.keys(cn.api).map(function (k) { return cn.api[k].spec.method; }).sort();
check('api exposes exactly the 24 RPC methods', JSON.stringify(apiMethods) === JSON.stringify(methods.slice().sort()), JSON.stringify(apiMethods));
for (const k of Object.keys(cn.api)) check('api.' + k + ' -> ' + cn.api[k].spec.method, cn.api[k].spec.object === 'luci.campusnet');
check('save_global params count', cn.api.saveGlobal.spec.params.length === 27, String(cn.api.saveGlobal.spec.params.length));
check('save_line params count', cn.api.saveLine.spec.params.length === 13);
check('line_add params count', cn.api.lineAdd.spec.params.length === 9);

check('fmtBytes 0', cn.fmtBytes(0) === '0 B');
check('fmtBytes 1536', cn.fmtBytes(1536) === '1.5 KB');
check('fmtRate small', cn.fmtRate(0.001) === '0.0M');
check('fmtRate mid', cn.fmtRate(1.234) === '1.23M');
check('fmtRate big', cn.fmtRate(12.34) === '12.3M');
check('fmtUptime none', cn.fmtUptime(0) === '—');
check('fmtUptime 90s', cn.fmtUptime(90) === '1m');
check('fmtUptime 90000', cn.fmtUptime(90000) === '1d 1h');

const sb = cn.statusBadge('online');
check('statusBadge online class', sb.attrs.class === 'cn-badge cn-st-ok' && sb.children[0] === '在线');
const sb2 = cn.statusBadge('weird_state');
check('statusBadge unknown fallback', sb2.attrs.class === 'cn-badge cn-st-gray' && sb2.children[0] === 'weird_state');
check('terminalBadge mobile', cn.terminalBadge('mobile').attrs.class === 'cn-badge cn-badge-mobile');
check('terminalBadge desktop', cn.terminalBadge('desktop').attrs.class === 'cn-badge cn-badge-desktop');

check('isOk true', cn.isOk({ ok: true }) === true);
check('isOk false', cn.isOk({ ok: false, error: 'x' }) === false);
check('isOk error only', cn.isOk({ error: 'x' }) === false);
check('isOk null', cn.isOk(null) === false);

notes.length = 0;
check('notifyResult ok', cn.notifyResult({ ok: true }, '成功文案') === true && notes.length === 1 && notes[0].text === '成功文案' && notes[0].kind === 'info');
notes.length = 0;
check('notifyResult fail', cn.notifyResult({ ok: false, error: '后端错误' }, '成功文案', '兜底') === false && notes[0].kind === 'error' && notes[0].text === '后端错误');
notes.length = 0;
check('notifyResult fail fallback', cn.notifyResult({ ok: false }, null, '兜底文案') === false && notes[0].text === '兜底文案');
notes.length = 0;
cn.notify('普通通知', 'warning');
check('notify kind', notes[0].kind === 'warning' && notes[0].text === '普通通知');
notes.length = 0;
check('notifyResult uses msg', cn.notifyResult({ ok: false, msg: '密码错误' }, null, '兜底') === false && notes[0].text === '密码错误' && notes[0].kind === 'error');

check('isIPv4 ok', cn.isIPv4('192.168.1.100') === true);
check('isIPv4 trim', cn.isIPv4(' 10.0.0.1 ') === true);
check('isIPv4 octet', cn.isIPv4('999.1.1.1') === false);
check('isIPv4 short', cn.isIPv4('1.2.3') === false);
check('isIPv4 empty', cn.isIPv4('') === false && cn.isIPv4(null) === false);

const box = E('div');
cn.fill(box, [E('span', {}, 'a'), 'b', null, false]);
check('fill mixed', box.children.length === 2 && box.children[1].tag === '#text' && box.children[1].text === 'b');
cn.setText(box, 'x');
check('setText', box.textContent === 'x');

cn.init();
check('init injects style once', !!styles['cn-shared-style'] && styles['cn-shared-style'].textContent.indexOf('.cn-badge{') === 0);
const before = Object.keys(styles).length;
cn.init();
check('init idempotent', Object.keys(styles).length === before);

// run(): button state + graded notification
const btn = { disabled: false, classList: { c: null, add: function (c) { this.c = c; }, remove: function (c) { this.c = null; } } };
notes.length = 0;
const p1 = cn.run(btn, Promise.resolve({ ok: true }), { ok: '已完成', fail: '失败' });
check('run disables button', btn.disabled === true && btn.classList.c === 'cn-busy');
p1.then(function (r) {
	check('run restores button', btn.disabled === false && btn.classList.c === null);
	check('run success note', notes.length === 1 && notes[0].text === '已完成');
	notes.length = 0;
	return cn.run(btn, Promise.reject(new Error('network down')), { fail: '调用失败' });
}).then(async function () {
	check('run transport error note', notes.length === 1 && notes[0].kind === 'error' && notes[0].text.indexOf('network down') > 0);
	check('run restores after error', btn.disabled === false);

	// ---------- pages ----------
	const deps = { view: view, ui: ui, poll: poll, 'view.campusnet.common': cn };
	const statusSample = {
		ok: true, version: '3.0.10', base_dev: 'eth1', online_count: 8, online_v6_count: 8, total_count: 8,
		total_rx_mbps: 0.5, total_tx_mbps: 4.5, daemon_running: true,
		globals: { portal: '192.168.200.2', cake_diffserv: 'diffserv4', cake_rtt: '30ms', require_https: true, base_iface: 'wan' },
		traffic: { phase: 'active', active_lines: 8, offload: { active: false } },
		portal_select: { client: '192.168.1.100', iface: 'vwan2', table: '20', portal: '192.168.200.2' },
		accounts: [{ owner: '我', account_full: '2024000000@cmcc', desktop: { iface: 'wan', auth_status: 'online', mwan3: 'online' }, mobile: null }],
		lines: [{
			name: 'wan', iface: 'wan', enabled: true, auto_reauth: true, owner: '我', account: '2024000000', account_full: '2024000000@cmcc',
			has_password: true, isp: 'cmcc', terminal: 'desktop', protocol: '', weight: 1, down_mbit: 46, up_mbit: 46,
			dev: 'eth1', ip: '10.16.12.115', ipv6: '2409::1', mac: 'aa:bb:cc:dd:ee:ff', carrier: true, up: true, uptime: 90000,
			rx_bytes: 84426301262, tx_bytes: 123, rx_mbps: 0.01, tx_mbps: 0.2, rtt_ms: 12,
			mwan3: 'online', mwan3_v6: 'online', mwan3_latency_ms: 15, mwan3_loss_pct: 0,
			auth_status: 'online', auth_msg: '已认证且外网正常', online_uid: '2024000000', online_terminal: 'desktop', mismatch: false,
			last_check: 1, last_ok: 2, cake_down: { drops: 3 }, cake_up: { drops: 4 }
		}, {
			name: 'vwan2', iface: 'vwan2', enabled: true, auto_reauth: false, owner: '室友', account: '', account_full: '',
			has_password: false, isp: 'cmcc', terminal: 'mobile', protocol: '', weight: 1, down_mbit: 46, up_mbit: 46,
			dev: 'veth1', ip: '10.16.25.32', ipv6: '', mac: '02:ca:00:00:00:01', carrier: true, up: true, uptime: 100,
			rx_bytes: 1, tx_bytes: 2, rx_mbps: 0, tx_mbps: 0, rtt_ms: 0,
			mwan3: 'offline', mwan3_v6: '', mwan3_latency_ms: 0, mwan3_loss_pct: 0,
		auth_status: 'paused', auth_msg: '已暂停自动重连', online_uid: '', online_terminal: '', mismatch: false,
		last_check: 1, last_ok: 0, cake_down: null, cake_up: null
		}],
		sys_ifaces: [
			{ iface: 'wan', device: 'eth1', proto: 'dhcp', managed: false },
			{ iface: 'vwan2', device: 'veth1', proto: 'dhcp', managed: true }
		]
	};
	// status / lines calls made by immediate refreshes return the same sample.
	globalThis.__linesResponse = statusSample;

	// overview
	const OvClass = loadModule('overview.js', deps);
	const ov = new OvClass();
	check('overview has load/render/build/update', typeof ov.load === 'function' && typeof ov.render === 'function' && typeof ov.build === 'function' && typeof ov.update === 'function');
	let root = null;
	try { root = ov.render(statusSample); check('overview render ok', !!root && root.attrs.class === 'cbi-map'); }
	catch (e) { check('overview render ok', false, e.message); }
	check('overview poll registered', polls.length === 1 && polls[0].sec === 10);
	check('overview rendered table rows', textOf(root).indexOf('vwan2') > 0 && textOf(root).indexOf('线路实时明细') > 0);
	check('overview card values', ov.refs.online.textContent === '8 / 8 · v6:8' && ov.refs.rate.textContent.indexOf('↓') === 0);
	check('overview alerts built', ov.refs.alerts.children.length === 1 && textOf(ov.refs.alerts).indexOf('临时门户选路生效中') >= 0);

	// incremental rendering: identical payload is a no-op, a changed rate only
	// refills that cell and keeps the action buttons alive
	const row0 = ov.refs.lineRows[0];
	const actionsBefore = row0.tds[7].children[0];
	const btnBefore = actionsBefore.children[0];
	const sigBefore = ov.refs.lastSig;
	ov.update(JSON.parse(JSON.stringify(statusSample)));
	check('update no-op on identical payload', ov.refs.lastSig === sigBefore && row0.tds[7].children[0] === actionsBefore);
	const changed = JSON.parse(JSON.stringify(statusSample));
	changed.lines[0].rx_mbps = 9.99;
	ov.update(changed);
	check('incremental keeps action buttons', row0.tds[7].children[0] === actionsBefore && actionsBefore.children[0] === btnBefore);
	check('incremental refills rate cell', textOf(row0.tds[5]).indexOf('9.99M') > 0);
	check('incremental keeps other rows', ov.refs.lineRows[1].tds[5].children.length === 2);
	const removed = JSON.parse(JSON.stringify(statusSample));
	removed.lines = removed.lines.slice(0, 1);
	ov.update(removed);
	check('line removal rebuilds rows', ov.refs.lineRows.length === 1 && ov.refs.lineRows[0].iface === 'wan');
	const empty = JSON.parse(JSON.stringify(statusSample));
	empty.lines = [];
	ov.update(empty);
	check('empty lines placeholder', ov.refs.lineRows.length === 0 && textOf(ov.refs.linesBody).indexOf('暂无线路') > 0);
	ov.update(statusSample);
	check('rows restored', ov.refs.lineRows.length === 2);

	// portal modal: invalid IP is rejected client-side, valid IP calls the backend
	modals.length = 0;
	const portalBtn = ov.refs.lineRows[0].tds[7].children[0].children[4];
	portalBtn.attrs.click({ currentTarget: portalBtn });
	check('portal modal opened', modals.length === 1 && modals[0].title.indexOf('临时门户选路') >= 0);
	const modal = modals[0].content;
	const pInput = modal[1].children[1].children[0];
	const pErr = modal[2];
	const pOk = modal[3].children[2];
	calls.length = 0;
	pInput.value = '999.1.1.1';
	pOk.attrs.click({ currentTarget: pOk });
	check('portal invalid ip rejected', pErr.textContent.indexOf('有效的 IPv4') > 0 && calls.length === 0);
	pInput.value = ' 192.168.1.100 ';
	pOk.attrs.click({ currentTarget: pOk });
	check('portal valid ip calls backend', calls.length === 1 && calls[0].method === 'select_portal' && calls[0].args[0] === '192.168.1.100' && calls[0].args[1] === 'wan');

	// action button uses cn.run (button disabled while in flight)
	const loginBtn = ov.refs.lineRows[0].tds[7].children[0].children[0];
	await tick();          // let earlier (portal) refreshes settle
	calls.length = 0;
	loginBtn.attrs.click({ currentTarget: loginBtn });
	check('login button uses api.login', calls.length === 1 && calls[0].method === 'login' && calls[0].args[0] === 'wan');
	check('login button disabled in flight', loginBtn.disabled === true && loginBtn.classList && loginBtn.classList.c === 'cn-busy');
	await tick();
	check('login triggers immediate refresh', calls.length === 2 && calls[1].method === 'status');
	check('login button restored after refresh', loginBtn.disabled === false && loginBtn.classList.c === null);

	// 1-click pairing: confirm dialog, then a local refresh (no full reload)
	await tick();
	calls.length = 0; reloads = 0; modals.length = 0;
	const pairBtn = ov.refs.accBody.children[0].children[2].children[1].children[1];
	pairBtn.attrs.click({ currentTarget: pairBtn });
	check('pairing opens confirm dialog', modals.length === 1 && modals[0].title === '一键配对');
	dialogCancel();
	await tick();
	check('pairing cancel does nothing', calls.length === 0);
	modals.length = 0;
	pairBtn.attrs.click({ currentTarget: pairBtn });
	dialogOk();
	await tick();
	check('pairing calls pair_slot then status', calls.length === 2 && calls[0].method === 'pair_slot' && calls[0].args[0] === 'wan' && calls[1].method === 'status');
	check('pairing no full reload', reloads === 0);

	// polling: consecutive failures back off (10s -> 20s -> 40s -> 60s) and warn once
	const realNow = Date.now;
	let fakeNow = realNow();
	Date.now = function () { return fakeNow; };
	globalThis.__rejectRpc = true;
	calls.length = 0; notes.length = 0;
	await polls[0].fn();                                   // failure 1 (no extra delay)
	await polls[0].fn();                                   // failure 2 (10s)
	check('poll warns only at third failure', !notes.some(function (n) { return n.text.indexOf('轮询连续失败') >= 0; }));
	fakeNow += 11000;
	await polls[0].fn();                                   // failure 3 -> warning
	check('poll warns at third failure', notes.some(function (n) { return n.kind === 'warning' && n.text.indexOf('轮询连续失败') >= 0; }));
	const callsBeforeSkip = calls.length;
	await polls[0].fn();
	check('poll backoff skips tick', calls.length === callsBeforeSkip);
	fakeNow += 31000;
	await polls[0].fn();
	check('poll resumes after backoff', calls.length === callsBeforeSkip + 1);
	globalThis.__rejectRpc = false;
	fakeNow += 51000;
	await polls[0].fn();
	check('poll success after backoff', calls.length === callsBeforeSkip + 2);
	await polls[0].fn();
	check('poll backoff reset after success', calls.length === callsBeforeSkip + 3);
	Date.now = realNow;

	// lines
	globalThis.__linesResponse = statusSample;
	const LnClass = loadModule('lines.js', deps);
	const ln = new LnClass();
	check('lines has load/render/update/refresh/openLineModal', typeof ln.load === 'function' && typeof ln.render === 'function' && typeof ln.update === 'function' && typeof ln.refresh === 'function' && typeof ln.openLineModal === 'function');
	let lroot = null;
	try { lroot = ln.render(statusSample); check('lines render ok', !!lroot); }
	catch (e) { check('lines render ok', false, e.message); }
	check('lines rendered both rows', textOf(lroot).indexOf('vwan2') > 0 && textOf(lroot).indexOf('wan (主口)') > 0);

	const ctrl = function (m, i) { return m[i].children[1].children[0]; };
	const errOf = function (m, i) { return m[i].children[1].children[2]; };
	const saveBtn = function (m) { return m[m.length - 1].children[2]; };

	// edit a plugin-managed MACVLAN line: MAC is editable
	modals.length = 0;
	calls.length = 0; hidden = 0; reloads = 0;
	try { ln.openLineModal(statusSample.lines[1], false); check('lines edit modal ok', modals.length === 1 && modals[0].title.indexOf('编辑线路: vwan2') >= 0); }
	catch (e) { check('lines edit modal ok', false, e.message); }
	const em = modals[0].content;
	check('managed line mac editable', ctrl(em, 6).disabled !== true);

	// empty MAC: rejected when the line already has one, allowed when it has none
	modals.length = 0; calls.length = 0;
	ln.openLineModal(statusSample.lines[1], false);
	const em2 = modals[0].content;
	ctrl(em2, 6).value = '';
	saveBtn(em2).attrs.click({ currentTarget: saveBtn(em2) });
	check('empty mac rejected when line has one', calls.length === 0 && errOf(em2, 6).textContent.indexOf('MAC 地址不能为空') >= 0);
	const noMacLine = JSON.parse(JSON.stringify(statusSample.lines[1]));
	noMacLine.mac = '';
	modals.length = 0; calls.length = 0;
	ln.openLineModal(noMacLine, false);
	const em3 = modals[0].content;
	ctrl(em3, 6).value = '';
	saveBtn(em3).attrs.click({ currentTarget: saveBtn(em3) });
	check('empty mac allowed when line has none', calls.length === 1 && calls[0].method === 'save_line' && calls[0].args[9] === null && errOf(em3, 6).textContent === '');
	await tick();

	// invalid values block the RPC and show inline errors
	calls.length = 0;
	ctrl(em, 2).value = 'bad\tpw';
	ctrl(em, 6).value = 'zz:zz:zz:zz:zz:zz';
	ctrl(em, 7).value = '0';
	ctrl(em, 8).value = '10001';
	ctrl(em, 9).value = '';
	saveBtn(em).attrs.click({ currentTarget: saveBtn(em) });
	check('invalid form blocks rpc', calls.length === 0, JSON.stringify(calls.map(function (c) { return c.method; })));
	check('password error shown', errOf(em, 2).textContent.indexOf('控制字符') > 0);
	check('mac error shown', errOf(em, 6).textContent.indexOf('MAC 地址格式无效') >= 0);
	check('weight error shown', errOf(em, 7).textContent.indexOf('1–100') > 0);
	check('down error shown', errOf(em, 8).textContent.indexOf('0–10000') > 0);
	check('up error shown', errOf(em, 9).textContent.indexOf('0–10000') > 0);

	// live validation clears a corrected field
	ctrl(em, 7).value = '5';
	fire(ctrl(em, 7), 'input');
	check('live validation clears error', errOf(em, 7).textContent === '');

	// valid values -> one save_line call with numeric args, modal closed, local refresh
	ctrl(em, 2).value = 'goodpass';
	ctrl(em, 6).value = '02:ca:11:22:33:44';
	ctrl(em, 8).value = '0';
	ctrl(em, 9).value = '60';
	await tick();          // let earlier (overview) async handlers settle
	hidden = 0;
	calls.length = 0;
	saveBtn(em).attrs.click({ currentTarget: saveBtn(em) });
	check('save_line called once', calls.length === 1 && calls[0].method === 'save_line');
	const sa = calls[0].args;
	check('save_line args', sa[0] === 'vwan2' && sa[5] === 'goodpass' && sa[9] === '02:ca:11:22:33:44' && sa[10] === 5 && sa[11] === 0 && sa[12] === 60, JSON.stringify(sa));
	await tick();
check('modal closed after save', hidden === 1, 'hidden=' + hidden);
	check('local refresh after save', calls.length === 2 && calls[1].method === 'lines');
	check('no full page reload after save', reloads === 0);

	// physical / imported line: MAC field disabled, mac sent as null
	modals.length = 0; calls.length = 0;
	ln.openLineModal(statusSample.lines[0], false);
	const pm = modals[0].content;
	check('physical line mac disabled', ctrl(pm, 6).disabled === true && textOf(pm[6]).indexOf('不支持通过本插件修改 MAC') > 0);
	ctrl(pm, 6).value = '02:ca:99:99:99:99';
	saveBtn(pm).attrs.click({ currentTarget: saveBtn(pm) });
	check('physical line mac not sent', calls.length === 1 && calls[0].method === 'save_line' && calls[0].args[9] === null);
	await tick();

	// new line: empty MAC allowed (random), numbers sent as numbers
	modals.length = 0; calls.length = 0;
	ln.openLineModal(null, true);
	const nm = modals[0].content;
	ctrl(nm, 2).value = 'pw1';
	ctrl(nm, 7).value = '3'; ctrl(nm, 8).value = '40'; ctrl(nm, 9).value = '40';
	saveBtn(nm).attrs.click({ currentTarget: saveBtn(nm) });
	check('line_add called', calls.length === 1 && calls[0].method === 'line_add');
	const na = calls[0].args;
	check('line_add args', na[2] === 'pw1' && na[5] === '' && na[6] === 3 && na[7] === 40 && na[8] === 40, JSON.stringify(na));
	await tick();

	modals.length = 0; calls.length = 0;
	ln.openLineModal(null, true);
	const nm2 = modals[0].content;
	ctrl(nm2, 6).value = 'not-a-mac';
	saveBtn(nm2).attrs.click({ currentTarget: saveBtn(nm2) });
check('new line bad mac blocked', calls.length === 0 && errOf(nm2, 6).textContent.indexOf('MAC 地址格式无效') >= 0);

	// delete: confirm dialog, warning surfaced, local refresh, no reload
	calls.length = 0; notes.length = 0; reloads = 0; modals.length = 0;
	globalThis.__nextRpcResponse = { ok: true, iface: 'vwan2', dev: 'veth1', warning: '配置已删除，但设备 veth1 仍存在，请稍后重试或手动清理' };
	const delBtn = ln.refs.body.children[1].children[5].children[0].children[1];
	delBtn.attrs.click({ currentTarget: delBtn });
	check('delete opens confirm dialog', modals.length === 1 && modals[0].title === '删除线路');
	dialogCancel();
	await tick();
	check('delete cancel does nothing', calls.length === 0);
	modals.length = 0;
	delBtn.attrs.click({ currentTarget: delBtn });
	dialogOk();
	await tick();
	check('line_delete called', calls.length >= 1 && calls[0].method === 'line_delete' && calls[0].args[0] === 'vwan2');
	check('delete warning surfaced', notes.some(function (n) { return n.kind === 'warning' && n.text.indexOf('仍存在') > 0; }));
	check('delete refreshes locally', calls.length === 2 && calls[1].method === 'lines');
	check('delete no full reload', reloads === 0);

	// toolbar: refresh button re-reads the lines; import triggers a local refresh
	const refreshBtnL = lroot.children[2].children[1];
	calls.length = 0;
	refreshBtnL.attrs.click({ currentTarget: refreshBtnL });
	await tick();
	check('lines refresh button calls api.lines', calls.length === 1 && calls[0].method === 'lines');

	calls.length = 0; notes.length = 0;
	globalThis.__nextRpcResponse = { ok: true, imported: ['vwan9', 'vwan10'], count: 2 };
	const importBtn = lroot.children[2].children[2];
	importBtn.attrs.click({ currentTarget: importBtn });
	await tick();
	check('import called and refreshed', calls.length === 2 && calls[0].method === 'import_existing' && calls[1].method === 'lines');
	check('import notification', notes.some(function (n) { return n.text.indexOf('vwan9, vwan10') > 0; }));
	globalThis.__nextRpcResponse = null;

	ln.update({ globals: { base_iface: 'wan' }, lines: [] });
	check('lines empty placeholder', textOf(ln.refs.body).indexOf('暂无线路') > 0);
	modals.length = 0;

	// settings
	const StClass = loadModule('settings.js', deps);
	const st = new StClass();
	check('settings has load/render', typeof st.load === 'function' && typeof st.render === 'function');
	const logSample = [
		'[2026-12-31 22:00:00] [INFO] 测试日志一',
		'[2026-12-31 22:01:00] [WARN] 警告日志',
		'[2026-12-31 22:02:00] [ERROR] 错误日志'
	];
	let sroot = null;
	try { sroot = st.render([statusSample, { ok: true, logs: logSample }]); check('settings render ok', !!sroot); }
	catch (e) { check('settings render ok', false, e.message); }
	check('settings rendered sections', textOf(sroot).indexOf('认证与接口') > 0 && textOf(sroot).indexOf('最近日志') > 0);

	const sec = function (i) { return sroot.children[i]; };
	const fCtl = function (s, i) { return s.children[1 + i].children[1].children[0]; };
	const fErr = function (s, i) { return s.children[1 + i].children[1].children[2]; };
	const s1 = sec(1), s2 = sec(2), s3 = sec(3), s4 = sec(4), s5 = sec(5);
	const saveBtnS = s3.children[7].children[0];

	// invalid values block the call and show inline errors
	fCtl(s1, 2).value = '999.1.1.1';
	fCtl(s1, 3).children[0].value = '70000';
	fCtl(s1, 3).children[1].value = '0';
	fCtl(s1, 4).value = 'ftp://x';
	fCtl(s1, 8).value = 'bad-iface';
	fCtl(s1, 9).value = 'bad dev!';
	fCtl(s2, 6).children[0].value = '0';
	fCtl(s2, 6).children[1].value = '10001';
	fCtl(s3, 0).value = '5';
	fCtl(s3, 1).value = '9';
	fCtl(s3, 3).value = '121';
	fCtl(s3, 4).value = '0';
	fCtl(s3, 5).value = '10';
	calls.length = 0;
	saveBtnS.attrs.click({ currentTarget: saveBtnS });
	check('settings invalid form blocks rpc', calls.length === 0);
	check('settings portal error', fErr(s1, 2).textContent.indexOf('认证门户 IP 无效') >= 0);
	check('settings ports error', fErr(s1, 3).textContent.indexOf('1–65535') >= 0);
	check('settings url error', fErr(s1, 4).textContent.indexOf('http://') >= 0);
	check('settings base iface error', fErr(s1, 8).textContent.indexOf('主 WAN 逻辑接口名无效') >= 0);
	check('settings base dev error', fErr(s1, 9).textContent.indexOf('主物理 WAN 设备名无效') >= 0);
	check('settings bandwidth error', fErr(s2, 6).textContent.indexOf('1–10000') >= 0);
	check('settings interval error', fErr(s3, 0).textContent.indexOf('10–3600') >= 0);
	check('settings max parallel error', fErr(s3, 1).textContent.indexOf('1–8') >= 0);
	check('settings jitter error', fErr(s3, 3).textContent.indexOf('0–120') >= 0);
	check('settings fail threshold error', fErr(s3, 4).textContent.indexOf('1–10') >= 0);
	check('settings backoff error', fErr(s3, 5).textContent.indexOf('15–3600') >= 0);

	// valid values -> one save_global call with 27 args, numbers where expected
	fCtl(s1, 2).value = '192.168.200.2';
	fCtl(s1, 3).children[0].value = '803';
	fCtl(s1, 3).children[1].value = '801';
	fCtl(s1, 4).value = 'https://202.202.32.120:8443/Self';
	fCtl(s1, 8).value = 'wan';
	fCtl(s1, 9).value = '';
	fCtl(s2, 6).children[0].value = '46';
	fCtl(s2, 6).children[1].value = '46';
	fCtl(s3, 0).value = '60';
	fCtl(s3, 1).value = '4';
	fCtl(s3, 3).value = '0';
	fCtl(s3, 4).value = '2';
	fCtl(s3, 5).value = '300';
	calls.length = 0; notes.length = 0;
	saveBtnS.attrs.click({ currentTarget: saveBtnS });
	check('save_global called once', calls.length === 1 && calls[0].method === 'save_global');
	const ga = calls[0].args;
	check('save_global arg count', ga.length === 27, String(ga.length));
	check('save_global args', ga[0] === '192.168.200.2' && ga[1] === 803 && ga[2] === 801 && ga[3] === 'https://202.202.32.120:8443/Self'
		&& ga[5] === 'acsetting_post' && ga[8] === 'wan' && ga[9] === '' && ga[10] === 'vepa' && ga[12] === 'mwan3_native'
		&& ga[14] === 'diffserv4' && ga[15] === '30ms' && ga[17] === 46 && ga[18] === 46 && ga[19] === 60 && ga[20] === 4
		&& ga[22] === 0 && ga[23] === 2 && ga[24] === 300 && ga[25] === true, JSON.stringify(ga));
	await tick();
	check('save success notification', notes.some(function (n) { return n.text === '设置已保存并同步'; }));

	// unsaved-changes tracking: clean form leaves freely, dirty form blocks unload
	const beforeUnload = windowStub._l && windowStub._l.beforeunload;
	check('beforeunload handler registered', Array.isArray(beforeUnload) && beforeUnload.length === 1);
	const evClean = { prevented: false, preventDefault: function () { this.prevented = true; } };
	beforeUnload[0](evClean);
	check('clean form does not block unload', evClean.prevented === false);
	fCtl(s3, 0).value = '120';
	fire(fCtl(s3, 0), 'input');
	const evDirty = { prevented: false, preventDefault: function () { this.prevented = true; } };
	beforeUnload[0](evDirty);
	check('dirty form blocks unload', evDirty.prevented === true);
	check('dirty note shown', s3.children[7].children[1].textContent.indexOf('有未保存的修改') >= 0);
	calls.length = 0; notes.length = 0;
	saveBtnS.attrs.click({ currentTarget: saveBtnS });
	await tick();
	check('save clears dirty', s3.children[7].children[1].textContent === '' && calls.length === 1
		&& notes.some(function (n) { return n.text === '设置已保存并同步'; }));

	// backend rejection is surfaced
	globalThis.__nextRpcResponse = { ok: false, error: '巡检周期需为 10–3600 之间的整数' };
	notes.length = 0;
	saveBtnS.attrs.click({ currentTarget: saveBtnS });
	await tick();
	check('save backend error surfaced', notes.some(function (n) { return n.kind === 'error' && n.text.indexOf('巡检周期需为 10–3600') >= 0; }));
	globalThis.__nextRpcResponse = null;

	// diagnostics: structured table with status badges
	const diagBtn = s4.children[1].children[0];
	const diagBox = s4.children[2];
	globalThis.__nextRpcResponse = { ok: true, items: [
		{ name: '主物理 WAN 设备', ok: true, detail: 'eth1' },
		{ name: 'MWAN3 nftables 表', ok: false, detail: '未检测到' }
	] };
	calls.length = 0;
	diagBtn.attrs.click({ currentTarget: diagBtn });
	await tick();
	check('diagnose called', calls.length === 1 && calls[0].method === 'diagnose');
	check('diag summary', textOf(diagBox).indexOf('通过 1 / 2 项') >= 0);
	check('diag badges and details', textOf(diagBox).indexOf('异常') >= 0 && textOf(diagBox).indexOf('未检测到') >= 0);

	// sanitized bundle export
	const exportBtn = s4.children[1].children[1];
	globalThis.__nextRpcResponse = { ok: true, bundle: { version: '3.0.10', lines: [] } };
	modals.length = 0; notes.length = 0;
	exportBtn.attrs.click({ currentTarget: exportBtn });
	await tick();
	check('export modal opened', modals.length === 1 && modals[0].title.indexOf('脱敏诊断报告') >= 0);
	const copyBtn = modals[0].content[1].children[0];
	copyBtn.attrs.click({ currentTarget: copyBtn });
	await tick();
	check('copy notification', notes.some(function (n) { return n.text.indexOf('已复制') >= 0; }));
	// clipboard fallback failure is reported instead of silently succeeding
	execCommandResult = false;
	notes.length = 0;
	copyBtn.attrs.click({ currentTarget: copyBtn });
	await tick();
	check('copy failure notification', notes.some(function (n) { return n.kind === 'warning' && n.text.indexOf('自动复制失败') >= 0; }));
	execCommandResult = true;
	globalThis.__nextRpcResponse = null;

	// logs: level filter and refresh
	const logPre = s5.children[2];
	const levelSel = s5.children[1].children[0];
	const refreshBtn = s5.children[1].children[1];
	const logCount = s5.children[1].children[2];
	check('logs rendered', logPre.textContent.indexOf('测试日志一') >= 0 && logCount.textContent.indexOf('显示 3 / 3 行') >= 0);
	levelSel.value = 'warn';
	fire(levelSel, 'change');
	check('log filter warn', logPre.textContent.indexOf('警告日志') >= 0 && logPre.textContent.indexOf('测试日志一') < 0 && logCount.textContent.indexOf('显示 2 / 3 行') >= 0);
	levelSel.value = 'all';
	fire(levelSel, 'change');
	globalThis.__nextRpcResponse = { ok: true, logs: ['[2026-12-31 23:00:00] [INFO] 新日志'] };
	calls.length = 0;
	refreshBtn.attrs.click({ currentTarget: refreshBtn });
	await tick();
	check('log refresh called', calls.length === 1 && calls[0].method === 'logs');
	check('log refresh rendered', logPre.textContent.indexOf('新日志') >= 0 && logCount.textContent.indexOf('显示 1 / 1 行') >= 0);
	globalThis.__nextRpcResponse = null;

	// apply bandwidth to all lines: invalid blocked, cancel ignored, ok calls RPC with numbers
	const applyAllBtn = fCtl(s2, 6).children[2];
	fCtl(s2, 6).children[0].value = '0';
	calls.length = 0; modals.length = 0;
	applyAllBtn.attrs.click({ currentTarget: applyAllBtn });
	check('apply_bandwidth_all invalid blocked', calls.length === 0 && modals.length === 0 && fErr(s2, 6).textContent.indexOf('1–10000') >= 0);

	fCtl(s2, 6).children[0].value = '50';
	fCtl(s2, 6).children[1].value = '48';
	calls.length = 0; modals.length = 0; notes.length = 0;
	applyAllBtn.attrs.click({ currentTarget: applyAllBtn });
	check('apply_bandwidth_all opens confirm modal', modals.length === 1 && modals[0].title === '一键应用到全部线路');
	dialogCancel();
	await tick();
	check('apply_bandwidth_all cancel does nothing', calls.length === 0);

	modals.length = 0;
	globalThis.__nextRpcResponse = { ok: true, count: 2, down_mbit: 50, up_mbit: 48 };
	applyAllBtn.attrs.click({ currentTarget: applyAllBtn });
	dialogOk();
	await tick();
	check('apply_bandwidth_all called with numbers', calls.length === 1 && calls[0].method === 'apply_bandwidth_all' && calls[0].args[0] === 50 && calls[0].args[1] === 48, JSON.stringify(calls));
	check('apply_bandwidth_all notification', notes.some(function (n) { return n.text.indexOf('全部 2 条线路') >= 0 && n.text.indexOf('50 / 48') >= 0; }));
	globalThis.__nextRpcResponse = null;

	// api call passthrough
	calls.length = 0;
	cn.api.pauseLine('vwan2', true);
	check('api call recorded', calls.length === 1 && calls[0].method === 'pause_line' && calls[0].args[0] === 'vwan2' && calls[0].args[1] === true);

	console.log(failures ? '\nFAILED ' + failures + ' check(s)' : '\nALL SMOKE CHECKS PASSED');
	process.exit(failures ? 1 : 0);
}).catch(function (e) { console.error('HARNESS ERROR', e); process.exit(1); });
