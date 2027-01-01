'use strict';
'require view';
'require ui';
'require view.campusnet.common as cn';

var api = cn.api;

var ISPS = [
	['cmcc', '移动 (@cmcc)'],
	['telecom', '电信 (@telecom)'],
	['unicom', '联通 (@unicom)'],
	['xyw', '校园网/教师 (@xyw)'],
	['none', '无后缀'],
];

var TERMS = [['desktop', '💻 电脑 (desktop)'], ['mobile', '📱 手机 (mobile)']];
var PROTOS = [
	['', '跟随全局'],
	['acsetting_post', 'ACSetting POST (:801)'],
	['portal_xor', 'v4.5.2 加密 (:803)'],
	['portal_plain', 'Portal GET (:801)'],
];

var MAC_RE = /^[0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5}$/;

// ---------- validation (mirrors the rpcd rules so errors show before the call) ----------
function secretError(value) {
	if (!value) return '';
	if (value.length > 128) return '密码长度不能超过 128 个字符';
	for (var i = 0; i < value.length; i++) {
		if (value.charCodeAt(i) < 32) return '密码不能包含控制字符';
	}
	return '';
}

function macError(value, ctx) {
	if (!ctx.macEditable) return '';
	var v = String(value == null ? '' : value).trim();
	if (!v) return (ctx.isNew || !ctx.origMac) ? '' : 'MAC 地址不能为空（如需更换请填写新的 MAC 地址）';
	return MAC_RE.test(v) ? '' : 'MAC 地址格式无效';
}

function validate(values, ctx) {
	return {
		password: secretError(values.password),
		mac: macError(values.mac, ctx),
		weight: cn.intError('MWAN3 权重', values.weight, 1, 100),
		down: cn.intError('下行 CAKE 带宽', values.down, 0, 10000),
		up: cn.intError('上行 CAKE 带宽', values.up, 0, 10000)
	};
}

function hasError(errors) {
	for (var k in errors) {
		if (errors[k]) return true;
	}
	return false;
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () { return api.lines(); },

	// Re-fetch and re-render the table only (no full page reload).
	refresh: function () {
		var self = this;
		return api.lines().then(function (d) {
			if (d && d.ok !== false) self.update(d);
			return d;
		});
	},

	openLineModal: function (line, isNew) {
		var self = this;
		var sys = (!isNew && this.data) ? (this.data.sys_ifaces || []).filter(function (s) { return s.iface === line.iface; })[0] : null;
		// Only plugin-created MACVLAN lines can have their MAC changed here.
		var ctx = { isNew: isNew, macEditable: isNew || !!(sys && sys.managed), origMac: line ? (line.mac || '') : '' };

		var owner = cn.makeInput('text', line ? (line.owner || '') : '', '如：本人 / 张三 / 室友A');
		var acc = cn.makeInput('text', line ? (line.account || '') : '', '校园网学号/账号');
		var pw = cn.makeInput('password', '', line && line.has_password ? '已保存（只写不读，留空不改）' : '请输入密码');
		var isp = cn.makeSelect(ISPS, line ? line.isp : 'cmcc');
		var term = cn.makeSelect(TERMS, line ? line.terminal : 'desktop');
		var proto = cn.makeSelect(PROTOS, line ? (line.protocol || '') : '');
		var mac = cn.makeInput('text', line ? (line.mac || '') : '', isNew ? '留空自动生成随机 MAC' : '例如 02:ca:12:34:56:78');
		var weight = cn.makeInput('number', line ? line.weight : 1, '1');
		var down = cn.makeInput('number', line ? line.down_mbit : 50, '50');
		var up = cn.makeInput('number', line ? line.up_mbit : 50, '50');
		var enabled = E('input', { type: 'checkbox', checked: !line || line.enabled ? '' : null });
		var auto = E('input', { type: 'checkbox', checked: !line || line.auto_reauth ? '' : null });

		weight.min = 1; weight.max = 100;
		down.min = 0; down.max = 10000;
		up.min = 0; up.max = 10000;
		if (!ctx.macEditable) mac.disabled = true;

		var errs = {
			password: E('div', { class: 'cn-err-text' }, ''),
			mac: E('div', { class: 'cn-err-text' }, ''),
			weight: E('div', { class: 'cn-err-text' }, ''),
			down: E('div', { class: 'cn-err-text' }, ''),
			up: E('div', { class: 'cn-err-text' }, '')
		};

		var read = function () {
			return {
				owner: owner.value.trim(), account: acc.value.trim(), password: pw.value,
				isp: isp.value, terminal: term.value, protocol: proto.value,
				mac: mac.value.trim(), weight: weight.value.trim(), down: down.value.trim(), up: up.value.trim()
			};
		};
		var showErrors = function (errors) {
			for (var k in errs) errs[k].textContent = errors[k] || '';
		};
		var liveValidate = function () { showErrors(validate(read(), ctx)); };

		[owner, acc, pw, mac, weight, down, up].forEach(function (el) { el.addEventListener('input', liveValidate); });
		[isp, term, proto].forEach(function (el) { el.addEventListener('change', liveValidate); });

		ui.showModal(isNew ? '新增虚拟线路 (MACVLAN)' : ('编辑线路: ' + line.iface), [
			cn.field('归属人 / 备注', owner),
			cn.field('校园网账号', acc),
			cn.field('密码 (只写不读)', pw, '留空表示不修改；长度 1–128，不能包含控制字符', errs.password),
			cn.field('运营商', isp),
			cn.field('终端类型（每人限 1电脑+1手机）', term),
			isNew ? E('span') : cn.field('认证协议', proto),
			cn.field('MAC 地址（可选锁定）', mac,
				ctx.macEditable ? (isNew ? '留空自动生成随机 MAC' : '修改后立即生效，不能为空') : '该线路使用物理接口，不支持通过本插件修改 MAC',
				errs.mac),
			cn.field('MWAN3 权重', weight, '1–100', errs.weight),
			cn.field('下行 CAKE (Mbps)', down, '0–10000，0 表示跟随全局默认', errs.down),
			cn.field('上行 CAKE (Mbps)', up, '0–10000，0 表示跟随全局默认', errs.up),
			isNew ? E('span') : E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, '启用认证 / 自动重连'),
				E('div', { class: 'cbi-value-field' }, E('div', { class: 'cn-check-group' }, [
					E('label', { class: 'cn-check-label' }, [enabled, '启用']),
					E('label', { class: 'cn-check-label' }, [auto, '自动重连'])
				]))
			]),
			E('div', { class: 'right' }, [
				E('button', { class: 'btn', click: ui.hideModal }, '取消'),
				' ',
				E('button', {
					class: 'btn cbi-button-save',
					click: function (ev) {
						var v = read();
						var errors = validate(v, ctx);
						showErrors(errors);
						if (hasError(errors)) return;

						var p = isNew
							? api.lineAdd(v.owner, v.account, v.password, v.isp, v.terminal, ctx.macEditable ? v.mac : '',
								Number(v.weight), Number(v.down), Number(v.up))
							: api.saveLine(line.iface, !!enabled.checked, !!auto.checked,
								v.owner, v.account, v.password ? v.password : null,
								v.isp, v.terminal, v.protocol,
								(ctx.macEditable && v.mac !== (line.mac || '')) ? v.mac : null,
								Number(v.weight), Number(v.down), Number(v.up));

						cn.run(ev.currentTarget, p, {
							ok: function (r) { return isNew ? ('已新增线路 ' + r.iface + ' (' + r.dev + ')') : ('已保存 ' + line.iface); },
							fail: '保存失败'
						}).then(function (r) {
							// Keep the modal open on failure so the reported problem can be fixed.
							if (!cn.isOk(r)) return;
							ui.hideModal();
							self.refresh();
						});
					}
				}, isNew ? '创建并加入聚合' : '保存')
			])
		]);
	},

	rows: function (data) {
		var self = this;
		var lines = data.lines || [];
		if (!lines.length) {
			return E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: '6' }, '暂无线路'));
		}
		return lines.map(function (l) {
			var isMain = l.iface === (data.globals?.base_iface || 'wan');
			var termPill = cn.terminalBadge(l.terminal);
			return E('tr', { class: 'tr' }, [
				E('td', { class: 'td' }, [
					E('strong', {}, l.iface + (isMain ? ' (主口)' : '')),
					E('div', { class: 'cn-muted cn-num' }, (l.dev || '自动') + (l.mac ? ' · ' + l.mac : ''))
				]),
				E('td', { class: 'td' }, E('strong', {}, l.owner || '未备注')),
				E('td', { class: 'td' }, [
					l.account_full || '未设置',
					E('div', { class: l.has_password ? 'cn-uid cn-uid-ok' : 'cn-warn-text' }, l.has_password ? '✓ 密码已加密保存' : '尚未设置密码')
				]),
				E('td', { class: 'td' }, termPill),
				E('td', { class: 'td cn-num' }, 'w' + l.weight + ' · ' + l.down_mbit + '/' + l.up_mbit + 'M'),
				E('td', { class: 'td' }, E('div', { class: 'cn-actions' }, [
					E('button', { class: 'btn cbi-button-edit', click: function () { self.openLineModal(l, false); } }, '编辑'),
					isMain ? E('span') : E('button', {
						class: 'btn cbi-button-remove',
						click: function (ev) {
							var btn = ev.currentTarget;
							cn.confirmDialog('删除线路', '确认无感删除虚拟线路 ' + l.iface + '？将清理其 MACVLAN 与 MWAN3 成员，不重启其他在线线路。', '删除').then(function (ok) {
								if (!ok) return;
								cn.run(btn, api.lineDelete(l.iface), {
									ok: '已删除线路 ' + l.iface,
									fail: '删除失败'
								}).then(function (r) {
									if (!cn.isOk(r)) return;
									if (r.warning) ui.addNotification(null, E('p', r.warning), 'warning');
									self.refresh();
								});
							});
						}
					}, '删除')
				]))
			]);
		});
	},

	update: function (data) {
		this.data = data;
		cn.fill(this.refs.body, this.rows(data));
	},

	render: function (data) {
		cn.init();
		var self = this;
		this.data = data;
		this.refs = { body: E('tbody') };

		var root = E('div', { class: 'cbi-map' }, [
			E('h2', {}, '线路与认证管理'),
			E('div', { class: 'cbi-map-descr' }, '系统自动校验每人「1 台电脑 + 1 台手机」名额，阻止同一账号+终端重复绑定导致互踢。密码采用只写不读加密保存。'),
			E('div', { class: 'cn-toolbar' }, [
				E('button', { class: 'btn cbi-button-add', click: function () { self.openLineModal(null, true); } }, '＋ 新增虚拟线路'),
				E('button', {
					class: 'btn cbi-button',
					title: '重新读取线路与认证状态（外部改动后使用）',
					click: function (ev) {
						cn.run(ev.currentTarget, self.refresh(), { fail: '刷新失败' });
					}
				}, '刷新'),
				E('button', {
					class: 'btn cbi-button-action',
					click: function (ev) {
						cn.run(ev.currentTarget, api.importExisting(), {
							ok: function (r) { return r.count ? ('已导入现有线路: ' + r.imported.join(', ')) : '没有发现需要导入的新 MWAN3 线路'; },
							fail: '导入失败'
						}).then(function (r) {
							if (cn.isOk(r) && r.count) self.refresh();
						});
					}
				}, '一键导入已有 MWAN3 线路')
			]),
			E('div', { class: 'cbi-section' }, [
				E('div', { class: 'cn-table-wrap' }, E('table', { class: 'table cn-table' }, [
					E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th', scope: 'col' }, '接口 / 设备 / MAC'),
						E('th', { class: 'th', scope: 'col' }, '归属人'),
						E('th', { class: 'th', scope: 'col' }, '账号 / 凭据'),
						E('th', { class: 'th', scope: 'col' }, '终端类型'),
						E('th', { class: 'th', scope: 'col' }, '权重 / 上下行 CAKE'),
						E('th', { class: 'th', scope: 'col' }, '操作')
					]),
					this.refs.body
				]))
			])
		]);

		this.update(data);
		return root;
	}
});
