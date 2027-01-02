'use strict';
'require view';
'require ui';
'require view.campusnet.common as cn';

var api = cn.api;

var LOG_LEVELS = [['all', '全部'], ['warn', '仅警告与错误']];
var MAX_LOG_LINES = 500;

// ---------- validation (mirrors rpcd save_global) ----------
function portalError(v) {
	return cn.isIPv4(v) ? '' : '认证门户 IP 无效';
}

function urlError(v) {
	return /^https?:\/\//.test(v) ? '' : '自服务系统地址需以 http:// 或 https:// 开头';
}

function ifaceError(v) {
	return /^[A-Za-z0-9_]{1,32}$/.test(v) ? '' : '主 WAN 逻辑接口名无效（仅字母、数字、下划线，1–32 位）';
}

function devError(v) {
	return (v === '' || /^[A-Za-z0-9_.-]{1,32}$/.test(v)) ? '' : '主物理 WAN 设备名无效（仅字母、数字、点、下划线、连字符，1–32 位）';
}

function hasError(errors) {
	for (var k in errors) {
		if (errors[k]) return true;
	}
	return false;
}

// ---------- structured diagnostics ----------
function diagTable(items) {
	if (!items.length) return E('p', '诊断未返回结果。');
	var okCount = items.filter(function (it) { return it.ok; }).length;
	return E('div', {}, [
		E('p', { class: (okCount === items.length ? 'cn-uid cn-uid-ok' : 'cn-warn-text') + ' cn-num' }, '通过 ' + okCount + ' / ' + items.length + ' 项'),
		E('div', { class: 'cn-table-wrap' }, E('table', { class: 'table cn-table cn-table-left' }, [
			E('tr', { class: 'tr table-titles' }, [
				E('th', { class: 'th', scope: 'col' }, '检查项'),
				E('th', { class: 'th', scope: 'col' }, '状态'),
				E('th', { class: 'th', scope: 'col' }, '详情')
			]),
			...items.map(function (it) {
				return E('tr', { class: 'tr' }, [
					E('td', { class: 'td' }, E('strong', {}, it.name)),
					E('td', { class: 'td' }, E('span', { class: 'cn-badge ' + (it.ok ? 'cn-st-ok' : 'cn-st-warn') }, it.ok ? '通过' : '异常')),
					E('td', { class: 'td' }, it.detail || '—')
				]);
			})
		]))
	]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () { return Promise.all([api.status(), api.logs()]); },

	render: function (res) {
		cn.init();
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
			['acsetting_post', 'ACSetting POST (:801，推荐)'],
			['portal_xor', 'Dr.COM v4.5.2 加密 (:803)'],
			['portal_plain', 'Portal GET (:801)'],
		].map(function (o) { return E('option', { value: o[0], selected: o[0] === (g.auth_protocol || 'acsetting_post') ? '' : null }, o[1]); }));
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
		var lineCount = (res[0] && Array.isArray(res[0].lines)) ? res[0].lines.length : 0;

		var interval = E('input', { type: 'number', class: 'cbi-input-text', min: 10, max: 3600, value: g.check_interval || 60 });
		var maxPar = E('input', { type: 'number', class: 'cbi-input-text', min: 1, max: 8, value: g.max_parallel || 4 });
		var autoDhcp = E('input', { type: 'checkbox', checked: g.auto_dhcp_recover ? '' : null });
		var jitter = E('input', { type: 'number', class: 'cbi-input-text', min: 0, max: 120, value: g.jitter_max != null ? g.jitter_max : 12 });
		var failTh = E('input', { type: 'number', class: 'cbi-input-text', min: 1, max: 10, value: g.fail_threshold || 2 });
		var backoff = E('input', { type: 'number', class: 'cbi-input-text', min: 15, max: 3600, value: g.max_backoff || 300 });

		// ---------- inline validation ----------
		var errs = {
			portal: E('div', { class: 'cn-err-text' }, ''),
			ports: E('div', { class: 'cn-err-text' }, ''),
			selfUrl: E('div', { class: 'cn-err-text' }, ''),
			baseIface: E('div', { class: 'cn-err-text' }, ''),
			baseDev: E('div', { class: 'cn-err-text' }, ''),
			bandwidth: E('div', { class: 'cn-err-text' }, ''),
			interval: E('div', { class: 'cn-err-text' }, ''),
			maxPar: E('div', { class: 'cn-err-text' }, ''),
			jitter: E('div', { class: 'cn-err-text' }, ''),
			failTh: E('div', { class: 'cn-err-text' }, ''),
			backoff: E('div', { class: 'cn-err-text' }, '')
		};

		var validate = function () {
			return {
				portal: portalError(portal.value.trim()),
				ports: cn.intError('端口', pport.value, 1, 65535) || cn.intError('端口', lport.value, 1, 65535),
				selfUrl: urlError(selfUrl.value.trim()),
				baseIface: ifaceError(baseIface.value.trim()),
				baseDev: devError(baseDev.value.trim()),
				bandwidth: cn.intError('默认带宽', downM.value, 1, 10000) || cn.intError('默认带宽', upM.value, 1, 10000),
				interval: cn.intError('巡检周期', interval.value, 10, 3600),
				maxPar: cn.intError('并发探测线程数', maxPar.value, 1, 8),
				jitter: cn.intError('错峰抖动上限', jitter.value, 0, 120),
				failTh: cn.intError('掉线确认阈值', failTh.value, 1, 10),
				backoff: cn.intError('最大退避时间', backoff.value, 15, 3600)
			};
		};
		var showErrors = function (errors) {
			for (var k in errs) errs[k].textContent = errors[k] || '';
		};
		var liveValidate = function () { showErrors(validate()); };

		[portal, pport, lport, selfUrl, baseIface, baseDev, downM, upM, interval, maxPar, jitter, failTh, backoff]
			.forEach(function (el) { el.addEventListener('input', liveValidate); });

		// ---------- unsaved-changes tracking ----------
		var snapshot = function () {
			return [
				enabled.checked, reqHttps.checked, portal.value.trim(), pport.value.trim(), lport.value.trim(),
				selfUrl.value.trim(), autoKick.checked, proto.value, progIdx.value.trim(), pageIdx.value.trim(),
				baseIface.value.trim(), baseDev.value.trim(), mvMode.value,
				tEnabled.checked, bMode.value, cakeEn.checked, cakeDs.value, cakeRtt.value, ipv6Mw.checked,
				downM.value.trim(), upM.value.trim(),
				interval.value.trim(), maxPar.value.trim(), autoDhcp.checked, jitter.value.trim(),
				failTh.value.trim(), backoff.value.trim()
			].join('\u0001');
		};
		var saved = snapshot();
		var dirty = false;
		var dirtyNote = E('span', { class: 'cn-warn-text cn-dirty' }, '');
		var markDirty = function () {
			var now = snapshot() !== saved;
			if (now === dirty) return;
			dirty = now;
			dirtyNote.textContent = dirty ? '有未保存的修改' : '';
		};
		[enabled, reqHttps, portal, pport, lport, selfUrl, autoKick, proto, progIdx, pageIdx, baseIface, baseDev, mvMode,
			tEnabled, bMode, cakeEn, cakeDs, cakeRtt, ipv6Mw, downM, upM, interval, maxPar, autoDhcp, jitter, failTh, backoff]
			.forEach(function (el) {
				el.addEventListener('input', markDirty);
				el.addEventListener('change', markDirty);
			});
		window.addEventListener('beforeunload', function (e) {
			if (!dirty) return;
			e.preventDefault();
			e.returnValue = '';
		});

		// ---------- diagnostics ----------
		var diagBox = E('div', { class: 'cn-diag-box' });

		// ---------- logs ----------
		var logState = { all: logs, level: 'all' };
		var logPre = E('pre', { class: 'cn-pre' });
		var logCount = E('span', { class: 'cn-muted cn-num' }, '');
		var renderLogs = function () {
			var rows = logState.level === 'warn'
				? logState.all.filter(function (l) { return /\[(WARN|ERROR)\]/.test(l); })
				: logState.all;
			if (rows.length > MAX_LOG_LINES) rows = rows.slice(rows.length - MAX_LOG_LINES);
			logPre.textContent = rows.length ? rows.join('\n') : '暂无日志';
			cn.setText(logCount, '显示 ' + rows.length + ' / ' + logState.all.length + ' 行');
		};
		var levelSel = cn.makeSelect(LOG_LEVELS, 'all');
		levelSel.addEventListener('change', function () {
			logState.level = levelSel.value;
			renderLogs();
		});
		renderLogs();

		return E('div', { class: 'cbi-map' }, [
			E('h2', {}, 'CampusNet 高级设置与诊断'),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '认证与接口'),
				cn.field('启用自动守护', enabled),
				cn.field('明文 HTTP 访问告警', reqHttps),
				cn.field('认证门户 IP', portal, '认证门户的 IPv4 地址，例如 192.168.200.2', errs.portal),
				cn.field('登录 / 注销端口', E('div', { class: 'cn-inline' }, [pport, lport]), '1–65535；803 供 v4.5.2 加密登录，801 供 ACSetting/Portal 登录与注销', errs.ports),
				cn.field('自服务系统地址', selfUrl, '用于查询学校实测终端类型（PC/移动终端）与踢出冲突旧设备', errs.selfUrl),
				cn.field('名额被占时自动踢旧设备', autoKick, '开启后遇到名额冲突自动通过自服务注销同类型旧会话并重登（内置 3 分钟冷却防循环）'),
				cn.field('默认认证协议', proto),
				cn.field('program_index / page_index', E('div', { class: 'cn-inline' }, [progIdx, pageIdx]), '仅 Dr.COM v4.5.2 (:803) 协议使用；已预填重邮模板 ID，门户更新时可修改'),
				cn.field('主 WAN 逻辑接口', baseIface, '仅字母、数字、下划线，例如 wan', errs.baseIface),
				cn.field('主物理 WAN 设备', baseDev, '百里 AX6000 2.5G 口留空自动识别即可', errs.baseDev),
				cn.field('MACVLAN 模式', mvMode),
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '负载均衡与 CAKE 队列调优'),
				cn.field('启用流控模块', tEnabled),
				cn.field('均衡模式', bMode),
				cn.field('启用 CAKE 上下行队列', cakeEn, '下行自动启用 ingress+ethernet，上行自动启用 ack-filter+ethernet'),
				cn.field('CAKE 优先级调度模式', cakeDs),
				cn.field('CAKE 目标 RTT 窗口', cakeRtt, '校园网到国内骨干约 10–30ms，设为 30ms 可更快压制满载排队延迟'),
				cn.field('新增线路自动启用 IPv6 多线聚合', ipv6Mw, '创建虚拟线时自动配置配套 DHCPv6（唯一 DUID-LL）并加入 mwan3 balanced6'),
				cn.field('默认每线上下行带宽 (Mbps)', E('div', { class: 'cn-inline' }, [
					downM,
					upM,
					E('button', {
						type: 'button',
						class: 'btn cbi-button-action',
						click: function (ev) {
							var bwErr = cn.intError('默认带宽', downM.value, 1, 10000) || cn.intError('默认带宽', upM.value, 1, 10000);
							errs.bandwidth.textContent = bwErr || '';
							if (bwErr) return;
							var d = parseInt(downM.value, 10);
							var u = parseInt(upM.value, 10);
							var btn = ev.currentTarget;
							cn.confirmDialog(
								'一键应用到全部线路',
								'将全部 ' + lineCount + ' 条线路及全局默认的下行 / 上行 CAKE 带宽统一设为 ' + d + ' / ' + u + ' Mbps，并立即触发流控同步？',
								'确认应用'
							).then(function (ok) {
								if (!ok) return;
								cn.run(btn, api.applyBandwidthAll(d, u), {
									ok: function (r) { return '已将全部 ' + (r.count != null ? r.count : lineCount) + ' 条线路及全局默认值统一为 ' + d + ' / ' + u + ' Mbps'; },
									fail: '批量修改失败'
								});
							});
						}
					}, '应用到全部线路')
				]), '1–10000；「保存并应用」仅改默认值，点「应用到全部线路」会覆盖所有现有线路', errs.bandwidth),
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '并行探测、自愈与重连策略'),
				cn.field('巡检周期 (秒)', interval, '10–3600', errs.interval),
				cn.field('并发探测线程数 (1-8)', maxPar, '百里 AX6000 四核推荐 4，15 条线约 2 秒完成一轮巡检', errs.maxPar),
				cn.field('无 IPv4 自动 DHCP 续期', autoDhcp, '链路正常但连续 2 轮无 IPv4 时自动 renew'),
				cn.field('多线随机错峰抖动上限 (秒)', jitter, '0–120，0 表示关闭错峰', errs.jitter),
				cn.field('掉线确认阈值 (次)', failTh, '1–10', errs.failTh),
				cn.field('最大指数退避 (秒)', backoff, '15–3600', errs.backoff),
				E('div', { class: 'cn-inline cn-section-bar' }, [
					E('button', {
						class: 'btn cbi-button-save',
						click: function (ev) {
							var errors = validate();
							showErrors(errors);
							if (hasError(errors)) return;
							cn.run(ev.currentTarget, api.saveGlobal(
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
							), { ok: '设置已保存并同步', fail: '保存失败' }).then(function (r) {
								if (!cn.isOk(r)) return;
								saved = snapshot();
								markDirty();
							});
						}
					}, '保存并应用'),
					dirtyNote
				])
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '环境诊断与脱敏导出'),
				E('div', { class: 'cn-inline' }, [
					E('button', {
						class: 'btn cbi-button-action',
						click: function (ev) {
							cn.run(ev.currentTarget, api.diagnose(), { fail: '诊断失败' }).then(function (r) {
								if (!cn.isOk(r)) return;
								cn.fill(diagBox, diagTable(r.items || []));
							});
						}
					}, '一键诊断'),
					E('button', {
						class: 'btn cbi-button',
						click: function (ev) {
							cn.run(ev.currentTarget, api.diagBundle(), { fail: '导出失败' }).then(function (r) {
								if (!cn.isOk(r)) return;
								var txt = JSON.stringify(r.bundle || {}, null, 2);
								ui.showModal('脱敏诊断报告（不含任何账号/密码/真实IP）', [
									E('pre', { class: 'cn-pre cn-pre-lg' }, txt),
									E('div', { class: 'right' }, [
										E('button', {
											class: 'btn cbi-button-action',
											click: function () {
												cn.copyText(txt).then(function () {
													cn.notify('已复制脱敏诊断报告到剪贴板');
												}, function () {
													cn.notify('自动复制失败，请手动选中上方 JSON 复制', 'warning');
												});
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
				E('div', { class: 'cn-inline cn-log-bar' }, [
					levelSel,
					E('button', {
						class: 'btn cbi-button',
						click: function (ev) {
							cn.run(ev.currentTarget, api.logs(), { fail: '读取日志失败' }).then(function (r) {
								if (!cn.isOk(r)) return;
								logState.all = r.logs || [];
								renderLogs();
							});
						}
					}, '刷新日志'),
					logCount
				]),
				logPre
			])
		]);
	}
});
