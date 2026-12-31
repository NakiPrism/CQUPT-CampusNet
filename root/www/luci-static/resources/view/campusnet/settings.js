'use strict';
'require view';
'require rpc';
'require ui';

var callStatus = rpc.declare({ object: 'luci.campusnet', method: 'status' });
var callSaveGlobal = rpc.declare({
	object: 'luci.campusnet', method: 'save_global',
	params: ['portal', 'portal_port', 'logout_port', 'self_service_url', 'auto_kick_conflict',
		'auth_protocol', 'program_index', 'page_index',
		'base_iface', 'base_device', 'macvlan_mode', 'traffic_enabled', 'balance_mode', 'cake_enabled',
		'cake_diffserv', 'cake_rtt', 'ipv6_multiwan', 'default_down_mbit', 'default_up_mbit', 'check_interval', 'max_parallel',
		'auto_dhcp_recover', 'jitter_max', 'fail_threshold', 'max_backoff', 'require_https', 'enabled']
});
var callDiagnose = rpc.declare({ object: 'luci.campusnet', method: 'diagnose' });
var callDiagBundle = rpc.declare({ object: 'luci.campusnet', method: 'diag_bundle' });
var callLogs = rpc.declare({ object: 'luci.campusnet', method: 'logs' });

function field(label, el, desc) {
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title' }, label),
		E('div', { class: 'cbi-value-field' }, [el, desc ? E('div', { class: 'cbi-value-description' }, desc) : ''])
	]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () { return Promise.all([callStatus(), callLogs()]); },

	render: function (res) {
		var g = (res[0] && res[0].globals) || {};
		var logs = (res[1] && res[1].logs) || [];

		var enabled = E('input', { type: 'checkbox', checked: g.enabled ? '' : null });
		var reqHttps = E('input', { type: 'checkbox', checked: g.require_https ? '' : null });
		var portal = E('input', { type: 'text', class: 'cbi-input-text', value: g.portal || '192.168.200.2' });
		var pport = E('input', { type: 'number', class: 'cbi-input-text', min: 1, max: 65535, value: g.portal_port || 803 });
		var lport = E('input', { type: 'number', class: 'cbi-input-text', min: 1, max: 65535, value: g.logout_port || 801 });
		var selfUrl = E('input', { type: 'text', class: 'cbi-input-text', value: g.self_service_url || 'https://202.202.32.120:8443/Self' });
		var autoKick = E('input', { type: 'checkbox', checked: g.auto_kick_conflict ? '' : null });
		var proto = E('select', { class: 'cbi-input-select' }, [
			['portal_xor', 'Dr.COM v4.5.2 加密 (:803, 推荐)'],
			['acsetting_post', 'ACSetting POST (:801)'],
			['portal_plain', 'Portal GET (:801)'],
		].map(function (o) { return E('option', { value: o[0], selected: o[0] === g.auth_protocol ? '' : null }, o[1]); }));
		var progIdx = E('input', { type: 'text', class: 'cbi-input-text', value: g.program_index || '', placeholder: '自动 XOR 编码' });
		var pageIdx = E('input', { type: 'text', class: 'cbi-input-text', value: g.page_index || '', placeholder: '自动 XOR 编码' });
		var baseIface = E('input', { type: 'text', class: 'cbi-input-text', value: g.base_iface || 'wan' });
		var baseDev = E('input', { type: 'text', class: 'cbi-input-text', value: g.base_device || '', placeholder: '留空自动识别 (' + (res[0]?.base_dev || '') + ')' });
		var mvMode = E('select', { class: 'cbi-input-select' }, [
			['vepa', 'vepa（推荐，避免校园网交换机 MAC 漂移告警）'],
			['private', 'private（严格隔离各虚拟口）'],
			['bridge', 'bridge'],
		].map(function (o) { return E('option', { value: o[0], selected: o[0] === (g.macvlan_mode || 'vepa') ? '' : null }, o[1]); }));

		var tEnabled = E('input', { type: 'checkbox', checked: g.traffic_enabled ? '' : null });
		var bMode = E('select', { class: 'cbi-input-select' }, [
			['mwan3_native', 'mwan3-nft 原生双栈均衡（推荐：TCP + UDP/QUIC + IPv6 单通零重复）'],
			['weighted_rr', '独立 inet campusnet 加权轮询（兼容旧版 mwan3 2.12）'],
		].map(function (o) { return E('option', { value: o[0], selected: o[0] === (g.balance_mode || 'mwan3_native') ? '' : null }, o[1]); }));
		var cakeEn = E('input', { type: 'checkbox', checked: g.cake_enabled ? '' : null });
		var cakeDs = E('select', { class: 'cbi-input-select' }, [
			['diffserv4', 'diffserv4（推荐：游戏/语音/SSH 优先，压低 P95 延迟）'],
			['besteffort', 'besteffort（纯公平队列）'],
			['diffserv3', 'diffserv3（3 级优先级）'],
		].map(function (o) { return E('option', { value: o[0], selected: o[0] === (g.cake_diffserv || 'diffserv4') ? '' : null }, o[1]); }));
		var cakeRtt = E('select', { class: 'cbi-input-select' }, [
			['30ms', '30ms（推荐：适配国内校园网/骨干网低延迟）'],
			['50ms', '50ms（跨省/跨网均衡）'],
			['100ms', '100ms（默认广域网）'],
		].map(function (o) { return E('option', { value: o[0], selected: o[0] === (g.cake_rtt || '30ms') ? '' : null }, o[1]); }));
		var ipv6Mw = E('input', { type: 'checkbox', checked: g.ipv6_multiwan !== false ? '' : null });
		var downM = E('input', { type: 'number', class: 'cbi-input-text', min: 1, max: 10000, value: g.default_down_mbit || 50 });
		var upM = E('input', { type: 'number', class: 'cbi-input-text', min: 1, max: 10000, value: g.default_up_mbit || 50 });

		var interval = E('input', { type: 'number', class: 'cbi-input-text', min: 10, max: 3600, value: g.check_interval || 60 });
		var maxPar = E('input', { type: 'number', class: 'cbi-input-text', min: 1, max: 8, value: g.max_parallel || 4 });
		var autoDhcp = E('input', { type: 'checkbox', checked: g.auto_dhcp_recover ? '' : null });
		var jitter = E('input', { type: 'number', class: 'cbi-input-text', min: 0, max: 120, value: g.jitter_max != null ? g.jitter_max : 12 });
		var failTh = E('input', { type: 'number', class: 'cbi-input-text', min: 1, max: 10, value: g.fail_threshold || 2 });
		var backoff = E('input', { type: 'number', class: 'cbi-input-text', min: 15, max: 3600, value: g.max_backoff || 300 });

		var diagBox = E('div', { style: 'margin-top:10px' });

		return E('div', { class: 'cbi-map' }, [
			E('h2', {}, 'CampusNet 高级设置与诊断'),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '认证与接口'),
				field('启用自动守护', enabled),
				field('明文 HTTP 访问告警', reqHttps),
				field('认证门户 IP', portal),
				field('登录 / 注销端口', E('div', { style: 'display:flex;gap:8px' }, [pport, lport])),
				field('自服务系统地址', selfUrl, '用于查询学校实测终端类型（PC/移动终端）与踢出冲突旧设备'),
				field('名额被占时自动踢旧设备', autoKick, '开启后遇到名额冲突自动通过自服务注销同类型旧会话并重登（内置 3 分钟冷却防循环）'),
				field('默认认证协议', proto),
				field('program_index / page_index', E('div', { style: 'display:flex;gap:8px' }, [progIdx, pageIdx]), '已预填重邮 Dr.COM v4.5.2 模板 ID，门户更新时可修改'),
				field('主 WAN 逻辑接口', baseIface),
				field('主物理 WAN 设备', baseDev, '百里 AX6000 2.5G 口留空自动识别即可'),
				field('MACVLAN 模式', mvMode),
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '负载均衡与 CAKE 队列调优'),
				field('启用流控模块', tEnabled),
				field('均衡模式', bMode),
				field('启用 CAKE 上下行队列', cakeEn, '下行自动启用 ingress+ethernet，上行自动启用 ack-filter+ethernet'),
				field('CAKE 优先级调度模式', cakeDs),
				field('CAKE 目标 RTT 窗口', cakeRtt, '校园网到国内骨干约 10–30ms，设为 30ms 可更快压制满载排队延迟'),
				field('新增线路自动启用 IPv6 多线聚合', ipv6Mw, '创建虚拟线时自动配置配套 DHCPv6（唯一 DUID-LL）并加入 mwan3 balanced6'),
				field('默认每线上下行带宽 (Mbps)', E('div', { style: 'display:flex;gap:8px' }, [downM, upM]), '单条线路可在「线路与认证」里单独覆盖'),
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '并行探测、自愈与重连策略'),
				field('巡检周期 (秒)', interval),
				field('并发探测线程数 (1-8)', maxPar, '百里 AX6000 四核推荐 4，15 条线约 2 秒完成一轮巡检'),
				field('无 IPv4 自动 DHCP 续期', autoDhcp, '链路正常但连续 2 轮无 IPv4 时自动 renew'),
				field('多线随机错峰抖动上限 (秒)', jitter),
				field('掉线确认阈值 (次)', failTh),
				field('最大指数退避 (秒)', backoff),
				E('div', { style: 'margin:12px 0' }, [
					E('button', {
						class: 'btn cbi-button-save',
						click: function () {
							callSaveGlobal(
								portal.value.trim(), parseInt(pport.value, 10) || 803, parseInt(lport.value, 10) || 801,
								selfUrl.value.trim(), !!autoKick.checked,
								proto.value, progIdx.value.trim(), pageIdx.value.trim(),
								baseIface.value.trim(), baseDev.value.trim(), mvMode.value,
								!!tEnabled.checked, bMode.value, !!cakeEn.checked, cakeDs.value, cakeRtt.value, !!ipv6Mw.checked,
								parseInt(downM.value, 10) || 50, parseInt(upM.value, 10) || 50,
								parseInt(interval.value, 10) || 60, parseInt(maxPar.value, 10) || 4,
								!!autoDhcp.checked, isNaN(parseInt(jitter.value, 10)) ? 12 : parseInt(jitter.value, 10),
								parseInt(failTh.value, 10) || 2, parseInt(backoff.value, 10) || 300,
								!!reqHttps.checked, !!enabled.checked
							).then(function (r) {
								if (r && r.ok) {
									ui.addNotification(null, E('p', '设置已保存并同步'));
								} else {
									ui.addNotification(null, E('p', '保存失败: ' + (r && r.error ? r.error : '未知错误')), 'error');
								}
							});
						}
					}, '保存并应用')
				])
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '环境诊断与脱敏导出'),
				E('div', { style: 'display:flex;gap:8px;flex-wrap:wrap' }, [
					E('button', {
						class: 'btn cbi-button-action',
						click: function () {
							callDiagnose().then(function (r) {
								diagBox.innerHTML = '';
								(r.items || []).forEach(function (it) {
									diagBox.appendChild(E('div', {
										style: 'padding:6px 10px;margin:4px 0;border-left:4px solid ' + (it.ok ? '#16a34a' : '#d97706')
									}, [E('strong', {}, (it.ok ? '✓ ' : '⚠ ') + it.name + '：'), it.detail]));
								});
							});
						}
					}, '一键诊断'),
					E('button', {
						class: 'btn cbi-button',
						click: function () {
							callDiagBundle().then(function (r) {
								var txt = JSON.stringify(r.bundle || {}, null, 2);
								ui.showModal('脱敏诊断报告（不含任何账号/密码/真实IP）', [
									E('pre', { style: 'max-height:360px;overflow:auto;padding:10px;background:#111;color:#ddd;font-size:12px' }, txt),
									E('div', { class: 'right' }, [
										E('button', {
											class: 'btn cbi-button-action',
											click: function () {
												if (navigator.clipboard) navigator.clipboard.writeText(txt);
												ui.addNotification(null, E('p', '已复制脱敏诊断报告到剪贴板'));
											}
										}, '复制 JSON'),
										' ',
										E('button', { class: 'btn', click: ui.hideModal }, '关闭')
									])
								]);
							});
						}
					}, '导出脱敏诊断报告')
				]),
				diagBox
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '最近日志'),
				E('pre', { style: 'max-height:260px;overflow:auto;padding:10px;background:#111;color:#ddd;border-radius:6px;font-size:12px' },
					logs.length ? logs.join('\n') : '暂无日志')
			])
		]);
	}
});
