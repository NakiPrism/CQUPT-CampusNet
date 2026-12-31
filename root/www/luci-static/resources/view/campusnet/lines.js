'use strict';
'require view';
'require rpc';
'require ui';

var callLines = rpc.declare({ object: 'luci.campusnet', method: 'lines' });
var callSaveLine = rpc.declare({
	object: 'luci.campusnet', method: 'save_line',
	params: ['iface', 'enabled', 'auto_reauth', 'owner', 'account', 'password', 'isp', 'terminal', 'protocol', 'mac', 'weight', 'down_mbit', 'up_mbit']
});
var callLineAdd = rpc.declare({
	object: 'luci.campusnet', method: 'line_add',
	params: ['owner', 'account', 'password', 'isp', 'terminal', 'mac', 'weight', 'down_mbit', 'up_mbit']
});
var callLineDel = rpc.declare({ object: 'luci.campusnet', method: 'line_delete', params: ['iface'] });
var callImport = rpc.declare({ object: 'luci.campusnet', method: 'import_existing' });

function makeInput(type, val, placeholder) {
	return E('input', { type: type, class: 'cbi-input-text', value: val ?? '', placeholder: placeholder || '' });
}

function makeSelect(options, selected) {
	return E('select', { class: 'cbi-input-select' }, options.map(function (o) {
		return E('option', { value: o[0], selected: String(o[0]) === String(selected) ? '' : null }, o[1]);
	}));
}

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
	['portal_xor', 'v4.5.2 加密 (:803)'],
	['acsetting_post', 'ACSetting POST (:801)'],
	['portal_plain', 'Portal GET (:801)'],
];

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () { return callLines(); },

	openLineModal: function (line, isNew) {
		var owner = makeInput('text', line ? (line.owner || '') : '', '如：本人 / 张三 / 室友A');
		var acc = makeInput('text', line ? (line.account || '') : '', '校园网学号/账号');
		var pw = makeInput('password', '', line && line.has_password ? '已保存（只写不读，留空不改）' : '请输入密码');
		var isp = makeSelect(ISPS, line ? line.isp : 'cmcc');
		var term = makeSelect(TERMS, line ? line.terminal : 'desktop');
		var proto = makeSelect(PROTOS, line ? (line.protocol || '') : '');
		var mac = makeInput('text', line ? (line.mac || '') : '', '留空自动生成随机 MAC');
		var weight = makeInput('number', line ? line.weight : 1, '1');
		var down = makeInput('number', line ? line.down_mbit : 50, '50');
		var up = makeInput('number', line ? line.up_mbit : 50, '50');
		var enabled = E('input', { type: 'checkbox', checked: !line || line.enabled ? '' : null });
		var auto = E('input', { type: 'checkbox', checked: !line || line.auto_reauth ? '' : null });

		ui.showModal(isNew ? '新增虚拟线路 (MACVLAN)' : ('编辑线路: ' + line.iface), [
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '归属人 / 备注'), E('div', { class: 'cbi-value-field' }, owner)]),
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '校园网账号'), E('div', { class: 'cbi-value-field' }, acc)]),
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '密码 (只写不读)'), E('div', { class: 'cbi-value-field' }, pw)]),
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '运营商'), E('div', { class: 'cbi-value-field' }, isp)]),
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '终端类型（每人限 1电脑+1手机）'), E('div', { class: 'cbi-value-field' }, term)]),
			isNew ? E('span') : E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '认证协议'), E('div', { class: 'cbi-value-field' }, proto)]),
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, 'MAC 地址（可选锁定）'), E('div', { class: 'cbi-value-field' }, mac)]),
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, 'MWAN3 权重'), E('div', { class: 'cbi-value-field' }, weight)]),
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '下行 CAKE (Mbps)'), E('div', { class: 'cbi-value-field' }, down)]),
			E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '上行 CAKE (Mbps)'), E('div', { class: 'cbi-value-field' }, up)]),
			isNew ? E('span') : E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title' }, '启用认证 / 自动重连'), E('div', { class: 'cbi-value-field' }, [enabled, ' 启用  ', auto, ' 自动重连'])]),
			E('div', { class: 'right' }, [
				E('button', { class: 'btn', click: ui.hideModal }, '取消'),
				' ',
				E('button', {
					class: 'btn cbi-button-save',
					click: function () {
						var p;
						if (isNew) {
							p = callLineAdd(owner.value.trim(), acc.value.trim(), pw.value, isp.value, term.value,
								mac.value.trim(), parseInt(weight.value, 10) || 1,
								parseInt(down.value, 10) || 50, parseInt(up.value, 10) || 50);
						} else {
							p = callSaveLine(line.iface, !!enabled.checked, !!auto.checked,
								owner.value.trim(), acc.value.trim(),
								pw.value ? pw.value : null,
								isp.value, term.value, proto.value,
								mac.value.trim() !== (line.mac || '') ? mac.value.trim() : null,
								parseInt(weight.value, 10) || 1, parseInt(down.value, 10) || 50, parseInt(up.value, 10) || 50);
						}
						p.then(function (r) {
							ui.hideModal();
							if (r && r.ok) {
								ui.addNotification(null, E('p', isNew ? ('已新增线路 ' + r.iface + ' (' + r.dev + ')') : ('已保存 ' + line.iface)));
								window.location.reload();
							} else {
								ui.addNotification(null, E('p', '操作失败: ' + (r?.error || '未知错误')), 'error');
							}
						});
					}
				}, isNew ? '创建并加入聚合' : '保存')
			])
		]);
	},

	render: function (data) {
		var self = this;
		var rows = (data.lines || []).map(function (l) {
			var isMain = l.iface === (data.globals?.base_iface || 'wan');
			var termPill = E('span', {
				style: 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;color:#fff;background:' +
					(l.terminal === 'mobile' ? '#7c3aed' : '#0284c7')
			}, l.terminal === 'mobile' ? '📱 手机' : '💻 电脑');
			return E('tr', { class: 'tr' }, [
				E('td', { class: 'td' }, [E('strong', {}, l.iface + (isMain ? ' (主口)' : '')), E('div', { style: 'font-size:11px;opacity:.7' }, (l.dev || '自动') + (l.mac ? ' · ' + l.mac : ''))]),
				E('td', { class: 'td' }, E('strong', {}, l.owner || '未备注')),
				E('td', { class: 'td' }, [(l.account_full || '未设置'), E('div', { style: 'font-size:11px;opacity:.7' }, l.has_password ? '密码已加密保存' : '尚未设置密码')]),
				E('td', { class: 'td' }, termPill),
				E('td', { class: 'td' }, 'w' + l.weight + ' · ' + l.down_mbit + '/' + l.up_mbit + 'M'),
				E('td', { class: 'td' }, E('div', { style: 'display:flex;gap:6px' }, [
					E('button', { class: 'btn cbi-button-edit', click: function () { self.openLineModal(l, false); } }, '编辑'),
					isMain ? E('span') : E('button', {
						class: 'btn cbi-button-remove',
						click: function () {
							if (!confirm('确认无感删除虚拟线路 ' + l.iface + '？将清理其 MACVLAN 与 MWAN3 成员，不重启其他在线线路。')) return;
							callLineDel(l.iface).then(function (r) {
								if (r && r.ok) {
									if (r.warning) {
										ui.addNotification(null, E('p', r.warning), 'warning');
										window.setTimeout(function () { window.location.reload(); }, 2500);
									} else {
										window.location.reload();
									}
								}
								else ui.addNotification(null, E('p', r?.error || '删除失败'), 'error');
							});
						}
					}, '删除')
				]))
			]);
		});

		return E('div', { class: 'cbi-map' }, [
			E('h2', {}, '线路与认证管理'),
			E('div', { class: 'cbi-map-descr' }, '系统自动校验每人「1 台电脑 + 1 台手机」名额，阻止同一账号+终端重复绑定导致互踢。密码采用只写不读加密保存。'),
			E('div', { style: 'margin:12px 0;display:flex;gap:8px;flex-wrap:wrap' }, [
				E('button', { class: 'btn cbi-button-add', click: function () { self.openLineModal(null, true); } }, '＋ 新增虚拟线路'),
				E('button', {
					class: 'btn cbi-button-action',
					click: function () {
						callImport().then(function (r) {
							if (r && r.ok) {
								ui.addNotification(null, E('p', r.count ? ('已导入现有线路: ' + r.imported.join(', ')) : '没有发现需要导入的新 MWAN3 线路'));
								if (r.count) window.location.reload();
							}
						});
					}
				}, '一键导入已有 MWAN3 线路')
			]),
			E('div', { class: 'cbi-section' }, [
				E('table', { class: 'table' }, [
					E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, '接口 / 设备 / MAC'),
						E('th', { class: 'th' }, '归属人'),
						E('th', { class: 'th' }, '账号 / 凭据'),
						E('th', { class: 'th' }, '终端类型'),
						E('th', { class: 'th' }, '权重 / 上下行 CAKE'),
						E('th', { class: 'th' }, '操作')
					]),
					...rows
				])
			])
		]);
	}
});
