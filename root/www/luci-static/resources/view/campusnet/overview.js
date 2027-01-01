'use strict';
'require view';
'require ui';
'require poll';
'require view.campusnet.common as cn';

var api = cn.api;
// Set in build(); lets module-level handlers refresh the page without a reload.
var pageRef = null;

function refreshIfOk(r) {
	if (!cn.isOk(r)) return r;
	api.status().then(function (fresh) {
		if (fresh && fresh.ok && pageRef) pageRef.update(fresh);
	}, function () {});
	return r;
}

// Polling with failure backoff: consecutive failures lengthen the effective
// interval (10s -> 20s -> 40s -> 60s) and one warning is shown at the third.
var pollState = { failures: 0, skipUntil: 0 };

function pollFailed() {
	pollState.failures++;
	var extra = Math.min(50, 10 * Math.pow(2, pollState.failures - 1) - 10);
	pollState.skipUntil = Date.now() + extra * 1000;
	if (pollState.failures === 3) cn.notify('状态轮询连续失败，已降低刷新频率', 'warning');
}

function pollStatus(self) {
	if (Date.now() < pollState.skipUntil) return Promise.resolve();
	return api.status().then(function (fresh) {
		if (!fresh || fresh.ok === false) {
			pollFailed();
			return;
		}
		pollState.failures = 0;
		pollState.skipUntil = 0;
		self.update(fresh);
	}, pollFailed);
}

// ---------- account terminal slots ----------
function slotPill(icon, label, slot, companionIface) {
	if (!slot) {
		var nodes = [ E('span', { class: 'cn-slot cn-slot-free' }, icon + ' ' + label + ': 空闲') ];
		if (companionIface) {
			nodes.push(E('button', {
				class: 'btn cbi-button cbi-button-add cn-btn-xs',
				title: '自动复制该账号的加密凭据并创建配套虚拟线路',
				click: function (ev) {
					var btn = ev.currentTarget;
					cn.confirmDialog('一键配对', '一键为该账号新增「' + label + '」配套虚拟线路（自动复用已加密保存的密码）？', '配对').then(function (ok) {
						if (!ok) return;
						cn.run(btn, api.pairSlot(companionIface), {
							ok: function (r) { return '已一键配对 ' + label + ' 线路 ' + r.iface + ' (' + r.dev + ')'; },
							fail: '配对失败'
						}).then(refreshIfOk);
					});
				}
			}, '+ 配对' + label));
		}
		return E('span', {}, nodes);
	}
	var ok = slot.auth_status === 'online' || slot.mwan3 === 'online';
	return E('span', { class: 'cn-slot' + (ok ? ' cn-slot-ok' : '') },
		icon + ' ' + label + ': ' + slot.iface + (ok ? ' (在线)' : ' (' + (slot.auth_status || '离线') + ')'));
}

// ---------- self-service online list ----------
function showSelfService(btn, accountFull, iface) {
	btn.disabled = true;
	ui.showModal('自服务实时在线列表 · ' + accountFull, [ E('p', '正在查询自服务系统...') ]);
	var failed = function (msg) {
		btn.disabled = false;
		ui.showModal('查询失败', [
			E('p', msg),
			E('div', { class: 'right' }, E('button', { class: 'btn', click: ui.hideModal }, '关闭'))
		]);
	};
	api.selfOnline(iface).then(function (r) {
		if (!r || !r.ok) {
			failed((r && r.error) || '无法查询自服务');
			return;
		}
		btn.disabled = false;
		var srows = (r.sessions || []).map(function (s) {
			return E('tr', { class: 'tr' }, [
				E('td', { class: 'td' }, s.ip || '—'),
				E('td', { class: 'td' }, s.mac || '—'),
				E('td', { class: 'td' }, s.terminal_raw || s.terminal || '—'),
				E('td', { class: 'td' }, E('button', {
					class: 'btn cbi-button-remove',
					click: function (ev) {
						cn.run(ev.currentTarget, api.kickSession(iface, s.sessionid), {
							ok: '已从自服务注销 ' + s.ip,
							fail: '注销失败'
						}).then(function (kr) { if (cn.isOk(kr)) ui.hideModal(); });
					}
				}, '踢下线'))
			]);
		});
		ui.showModal('自服务实时在线列表 · ' + accountFull, [
			srows.length ? E('div', { class: 'cn-table-wrap' }, E('table', { class: 'table' }, [
				E('tr', { class: 'tr table-titles' }, [
					E('th', { class: 'th', scope: 'col' }, 'IP 地址'),
					E('th', { class: 'th', scope: 'col' }, 'MAC'),
					E('th', { class: 'th', scope: 'col' }, '学校实测终端类型'),
					E('th', { class: 'th', scope: 'col' }, '操作')
				]),
				...srows
			])) : E('p', '该账号当前在自服务系统中无在线设备。'),
			E('div', { class: 'right', style: 'margin-top:10px' }, E('button', { class: 'btn', click: ui.hideModal }, '关闭'))
		]);
	}, function () {
		failed('无法查询自服务');
	});
}

function accountRows(accounts) {
	return accounts.map(function (a) {
		var sampleIface = (a.desktop && a.desktop.iface) || (a.mobile && a.mobile.iface) || '';
		return E('tr', { class: 'tr' }, [
			E('td', { class: 'td' }, E('strong', {}, a.owner || '未备注')),
			E('td', { class: 'td' }, a.account_full),
			E('td', { class: 'td' }, [
				slotPill('💻', '电脑', a.desktop, a.mobile ? a.mobile.iface : null),
				slotPill('📱', '手机', a.mobile, a.desktop ? a.desktop.iface : null)
			]),
			E('td', { class: 'td' }, sampleIface ? E('button', {
				class: 'btn cbi-button',
				click: function (ev) { showSelfService(ev.currentTarget, a.account_full, sampleIface); }
			}, '查自服务') : E('span'))
		]);
	});
}

// ---------- alerts ----------
function buildAlerts(data) {
	var out = [];
	var offload = (data.traffic || {}).offload || {};
	var ps = data.portal_select;

	if (data.globals?.require_https && window.location.protocol !== 'https:') {
		out.push(E('div', { class: 'alert-message warning' },
			'安全提示：当前正通过明文 HTTP 访问 LuCI，建议切换为 HTTPS 访问以保护路由器管理会话与账号凭据。'));
	}
	if (offload.active) {
		out.push(E('div', { class: 'alert-message warning' },
			'检测到防火墙已开启 Flow Offloading（' + (offload.hardware ? '硬件加速' : '软件加速') +
			'），可能绕过 CAKE 队列或 TCP 加权均衡。如出现限速/均衡不生效，请在「网络 → 防火墙」中关闭 Flow Offloading。'));
	}
	if (ps) {
		out.push(E('div', { class: 'alert-message notice cn-inline', style: 'justify-content:space-between' }, [
			E('span', {}, '临时门户选路生效中：本机 ' + ps.client + ' 访问 http://' + ps.portal + '/ 将强制走线路 ' + ps.iface + '（路由表 ' + ps.table + '）'),
			E('button', {
				class: 'btn cbi-button',
				click: function (ev) {
					cn.run(ev.currentTarget, api.clearPortal(), { ok: '已恢复默认门户选路', fail: '恢复默认门户选路失败' }).then(refreshIfOk);
				}
			}, '立即恢复')
		]));
	}
	return out;
}

// ---------- temporary portal routing (validated input instead of prompt()) ----------
function openPortalModal(iface) {
	var input = cn.makeInput('text', '', '例如 192.168.1.100');
	var err = E('div', { class: 'cn-err-text' }, '');
	var okBtn = E('button', {
		class: 'btn cbi-button cbi-button-save',
		click: function () {
			var ip = input.value.trim();
			if (!cn.isIPv4(ip)) {
				err.textContent = '请输入有效的 IPv4 地址（例如 192.168.1.100）';
				return;
			}
			err.textContent = '';
			cn.run(okBtn, api.selectPortal(ip, iface), {
				ok: function (r) {
					ui.hideModal();
					return '已生效！现在可直接打开 http://' + r.portal + '/ 操作线路 ' + iface;
				},
				fail: '设置失败'
			}).then(refreshIfOk);
		}
	}, '生效 20 分钟');

	ui.showModal('临时门户选路 · ' + iface, [
		E('p', '将本机访问认证门户的流量临时指向该线路，20 分钟后自动恢复。'),
		cn.field('本机局域网 IP', input, '你当前电脑/手机在路由器 LAN 中的 IPv4 地址'),
		err,
		E('div', { class: 'right' }, [
			E('button', { class: 'btn', click: ui.hideModal }, '取消'),
			' ',
			okBtn
		])
	]);
}

// ---------- per-line row: cell-level incremental rendering ----------
// Handlers read `row.data`, which is refreshed on every poll, so a cell that is
// not re-rendered still acts on the latest line state.
function lineButtons(row) {
	var cur = function () { return row.data; };
	var isOnline = row.data.auth_status === 'online';
	var btns = [];

	btns.push(E('button', {
		class: isOnline ? 'btn cbi-button' : 'btn cbi-button cbi-button-apply',
		click: function (ev) {
			var d = cur();
			cn.run(ev.currentTarget, api.login(d.iface), {
				ok: function (r) { return d.iface + ': ' + (r.msg || '已认证'); },
				fail: '认证失败'
			}).then(refreshIfOk);
		}
	}, '认证'));

	btns.push(E('button', {
		class: isOnline ? 'btn cbi-button' : 'btn cbi-button cbi-button-action',
		title: '先通过自服务踢出同终端类型的旧设备，再立刻重新认证本线',
		click: function (ev) {
			var btn = ev.currentTarget;
			var d = cur();
			cn.confirmDialog('踢旧重登', '通过自服务踢出「' + (d.terminal === 'mobile' ? '手机/移动终端' : '电脑/PC') + '」冲突旧设备并立刻重登 ' + d.iface + '？', '踢旧重登').then(function (ok) {
				if (!ok) return;
				cn.run(btn, api.kickAndLogin(d.iface), {
					ok: function (r) { return d.iface + ': ' + (r.msg || '成功'); },
					fail: '踢旧重登失败'
				}).then(refreshIfOk);
			});
		}
	}, '踢旧重登'));

	if (!row.data.auto_reauth || !row.data.enabled) {
		btns.push(E('button', {
			class: 'btn cbi-button cbi-button-action',
			click: function (ev) {
				var d = cur();
				cn.run(ev.currentTarget, api.resumeLine(d.iface), {
					ok: function (r) { return d.iface + ': ' + (r.msg || '已恢复'); },
					fail: '恢复失败'
				}).then(refreshIfOk);
			}
		}, '恢复'));
	} else {
		btns.push(E('button', {
			class: 'btn cbi-button',
			title: '注销该线路并暂停自动重连（方便室友临时拿回名额）',
			click: function (ev) {
				var btn = ev.currentTarget;
				var d = cur();
				cn.confirmDialog('注销并暂停', '注销 ' + d.iface + ' 并暂停自动重连？（可随时点「恢复」重新上线）', '注销并暂停').then(function (ok) {
					if (!ok) return;
					cn.run(btn, api.pauseLine(d.iface, true), {
						ok: function (r) { return d.iface + ': ' + (r.msg || '已暂停'); },
						fail: '暂停失败'
					}).then(refreshIfOk);
				});
			}
		}, '注销并暂停'));
	}

	btns.push(E('button', {
		class: 'btn cbi-button',
		title: '触发 DHCP 续期（无 IPv4 时使用）',
		click: function (ev) {
			var d = cur();
			cn.run(ev.currentTarget, api.renewDhcp(d.iface), {
				ok: function (r) { return d.iface + ': ' + (r.msg || '已续期'); },
				fail: '续期失败'
			}).then(refreshIfOk);
		}
	}, 'DHCP'));

	btns.push(E('button', {
		class: 'btn cbi-button',
		title: '临时将本机访问认证门户的流量指向该线路（20分钟自动恢复）',
		click: function () { openPortalModal(cur().iface); }
	}, '门户'));

	return btns;
}

var LINE_CELLS = [
	{
		key: function (l) { return [l.iface, l.dev, l.uptime].join('|'); },
		render: function (l) {
			return [ E('strong', {}, l.iface), E('div', { class: 'cn-muted' }, (l.dev || '—') + ' · ' + cn.fmtUptime(l.uptime)) ];
		}
	},
	{
		key: function (l) { return [l.ip, l.mwan3, l.mwan3_latency_ms, l.rtt_ms, l.mwan3_loss_pct, l.mwan3_v6].join('|'); },
		render: function (l) {
			var latMs = l.mwan3_latency_ms || l.rtt_ms || 0;
			var rttText = latMs > 0 ? (' · ' + latMs + 'ms' + (l.mwan3_loss_pct > 0 ? ('/' + l.mwan3_loss_pct + '%丢') : '')) : '';
			var v6Tag = l.mwan3_v6 === 'online' ? ' · v6✓' : '';
			return [ l.ip || '—', E('div', { class: 'cn-muted' }, (l.mwan3 || '—') + rttText + v6Tag) ];
		}
	},
	{
		key: function (l) { return [l.owner, l.account_full, l.online_uid, l.mismatch ? 1 : 0].join('|'); },
		render: function (l) {
			var nodes = [];
			if (l.owner) nodes.push(E('strong', { class: 'cn-owner' }, l.owner));
			nodes.push(E('span', {}, l.account_full || '未配置账号'));
			if (l.online_uid) {
				var sameUid = !l.mismatch && l.online_uid === l.account_full;
				nodes.push(E('div', { class: 'cn-uid ' + (l.mismatch ? 'cn-uid-bad' : 'cn-uid-ok') },
					sameUid ? '✓ 实测一致' : ('实测在线: ' + l.online_uid + (l.mismatch ? ' ⚠与配置不符' : ''))));
			}
			return nodes;
		}
	},
	{
		key: function (l) { return [l.online_terminal, l.terminal].join('|'); },
		render: function (l) {
			var nodes = [ cn.terminalBadge(l.online_terminal || l.terminal) ];
			if (l.online_terminal && l.online_terminal !== l.terminal) {
				nodes.push(E('div', { class: 'cn-warn-text' }, '配置为: ' + (l.terminal === 'mobile' ? '手机' : '电脑')));
			}
			return nodes;
		}
	},
	{
		key: function (l) { return [l.auth_status, l.auth_msg].join('|'); },
		render: function (l) {
			return [ cn.statusBadge(l.auth_status), E('div', { class: 'cn-muted' }, l.auth_msg || '') ];
		}
	},
	{
		key: function (l) { return [l.rx_mbps, l.tx_mbps, l.rx_bytes].join('|'); },
		render: function (l) {
			return [
				E('div', {}, '↓' + cn.fmtRate(l.rx_mbps) + ' / ↑' + cn.fmtRate(l.tx_mbps)),
				E('div', { class: 'cn-muted' }, '累计 ↓' + cn.fmtBytes(l.rx_bytes))
			];
		}
	},
	{
		key: function (l) { return [l.down_mbit, l.up_mbit, l.weight, l.cake_down ? l.cake_down.drops : '-', l.cake_up ? l.cake_up.drops : '-'].join('|'); },
		render: function (l) {
			var cakeDown = l.cake_down ? ('↓丢' + l.cake_down.drops) : '↓—';
			var cakeUp = l.cake_up ? ('↑丢' + l.cake_up.drops) : '↑—';
			return [
				E('div', {}, l.down_mbit + '/' + l.up_mbit + 'M (w' + l.weight + ')'),
				E('div', { class: 'cn-muted' }, 'CAKE ' + cakeDown + ' ' + cakeUp)
			];
		}
	},
	{
		key: function (l) { return [l.iface, l.auto_reauth ? 1 : 0, l.enabled ? 1 : 0, l.terminal, l.auth_status === 'online' ? 1 : 0].join('|'); },
		render: function (l, row) { return E('div', { class: 'cn-actions' }, lineButtons(row)); }
	}
];

var LINE_TD_CLASSES = ['td', 'td cn-num', 'td', 'td', 'td', 'td cn-num', 'td cn-num', 'td'];

function newLineRow(iface) {
	var tds = LINE_CELLS.map(function (_, i) { return E('td', { class: LINE_TD_CLASSES[i] || 'td' }); });
	return { iface: iface, tr: E('tr', { class: 'tr' }, tds), tds: tds, sigs: [], data: null };
}

function syncLineRow(row, l) {
	row.data = l;
	for (var i = 0; i < LINE_CELLS.length; i++) {
		var sig = LINE_CELLS[i].key(l);
		if (row.sigs[i] === sig) continue;
		row.sigs[i] = sig;
		cn.fill(row.tds[i], LINE_CELLS[i].render(l, row));
	}
}

function syncLines(refs, lines) {
	if (!lines.length) {
		if (!refs.linesEmpty) {
			refs.lineRows = [];
			refs.linesEmpty = true;
			cn.fill(refs.linesBody, E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: '8' }, '暂无线路')));
		}
		return;
	}
	refs.linesEmpty = false;
	var ids = lines.map(function (l) { return l.iface; });
	var same = ids.length === refs.lineRows.length && ids.every(function (id, i) { return refs.lineRows[i].iface === id; });

	if (!same) {
		refs.lineRows = lines.map(function (l) { return newLineRow(l.iface); });
		cn.fill(refs.linesBody, refs.lineRows.map(function (r) { return r.tr; }));
	}
	for (var i = 0; i < lines.length; i++) syncLineRow(refs.lineRows[i], lines[i]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () { return api.status(); },

	render: function (data) {
		cn.init();
		var container = E('div', { class: 'cbi-map' });
		this.build(container);
		this.update(data);
		poll.add(L.bind(function () {
			if (document.hidden) return Promise.resolve();
			return pollStatus(this);
		}, this), 10);
		return container;
	},

	// Static skeleton: built once, afterwards only changed parts are touched.
	build: function (container) {
		pageRef = this;
		var refs = this.refs = {
			title: E('h2'),
			desc: E('div', { class: 'cbi-map-descr' }),
			alerts: E('div'),
			online: E('div', { class: 'cn-card-value cn-card-value-lg' }),
			rate: E('div', { class: 'cn-card-value' }),
			traffic: E('div', { class: 'cn-card-value cn-card-value-sm' }),
			accSection: E('div', { class: 'cbi-section' }),
			accBody: E('tbody'),
			linesBody: E('tbody'),
			lineRows: [],
			linesEmpty: false,
			lastSig: '',
			alertsSig: '',
			accSig: ''
		};

		refs.accSection.appendChild(E('h3', {}, '账号终端额度总览（每人限 1 台电脑 + 1 台手机 · 支持一键配对 & 自服务实查）'));
		refs.accSection.appendChild(E('div', { class: 'cn-table-wrap' }, E('table', { class: 'table cn-table' }, [
			E('tr', { class: 'tr table-titles' }, [
				E('th', { class: 'th', scope: 'col' }, '归属人'),
				E('th', { class: 'th', scope: 'col' }, '校园网账号'),
				E('th', { class: 'th', scope: 'col' }, '终端名额占用情况'),
				E('th', { class: 'th', scope: 'col' }, '自服务')
			]),
			refs.accBody
		])));

		container.appendChild(refs.title);
		container.appendChild(refs.desc);
		container.appendChild(refs.alerts);
		container.appendChild(E('div', { class: 'cn-grid' }, [
			E('div', { class: 'cbi-section cn-card' }, [
				E('div', { class: 'cn-card-label' }, '在线线路 (v4 / v6)'),
				refs.online
			]),
			E('div', { class: 'cbi-section cn-card' }, [
				E('div', { class: 'cn-card-label' }, '实时聚合吞吐 (下/上)'),
				refs.rate
			]),
			E('div', { class: 'cbi-section cn-card' }, [
				E('div', { class: 'cn-card-label' }, '流控 / 并行守护'),
				refs.traffic
			]),
			E('div', { class: 'cbi-section cn-card cn-card-actions' }, [
				E('div', { class: 'cn-card-label' }, '快捷操作 · 10s 自动刷新'),
				E('div', { class: 'cn-inline' }, [
					E('button', {
						class: 'btn cbi-button cbi-button-action',
						click: function (ev) {
							cn.run(ev.currentTarget, api.loginAll(), { ok: '已触发全线并行检查与认证', fail: '触发失败' }).then(refreshIfOk);
						}
					}, '全线重检'),
					E('button', {
						class: 'btn cbi-button',
						click: function (ev) {
							cn.run(ev.currentTarget, api.trafficSync(), { ok: '已同步 nftables / CAKE 规则', fail: '同步失败' }).then(refreshIfOk);
						}
					}, '同步流控')
				])
			])
		]));
		container.appendChild(refs.accSection);
		container.appendChild(E('div', { class: 'cbi-section' }, [
			E('h3', {}, '线路实时明细（谁在登录 · 手机/电脑 · 延迟与速率）'),
			E('div', { class: 'cn-table-wrap' }, E('table', { class: 'table cn-table' }, [
				E('tr', { class: 'tr table-titles' }, [
					E('th', { class: 'th', scope: 'col' }, '接口 / 时长'),
					E('th', { class: 'th', scope: 'col' }, 'IPv4 / RTT'),
					E('th', { class: 'th', scope: 'col' }, '归属人 / 账号'),
					E('th', { class: 'th', scope: 'col' }, '终端类型'),
					E('th', { class: 'th', scope: 'col' }, '认证状态'),
					E('th', { class: 'th', scope: 'col' }, '实时速率'),
					E('th', { class: 'th', scope: 'col' }, '限速 / CAKE'),
					E('th', { class: 'th', scope: 'col' }, '操作')
				]),
				refs.linesBody
			]))
		]));
	},

	// Refresh only what changed; identical payloads are a no-op.
	update: function (data) {
		var refs = this.refs;
		var sig = JSON.stringify(data);
		if (sig === refs.lastSig) return;
		refs.lastSig = sig;

		var t = data.traffic || {};
		cn.setText(refs.title, 'CampusNet 聚合 v' + (data.version || '3.0.0') + ' · 运行概览');
		cn.setText(refs.desc,
			'OpenWrt / ImmortalWrt 25.12 原生事件驱动架构（ucode + uloop + rtnl + mwan3-nft + CAKE ' +
			(data.globals?.cake_diffserv || 'diffserv4') + ' ' + (data.globals?.cake_rtt || '30ms') + '）· 门户: ' +
			(data.globals?.portal || '—') + ' · 主物理 WAN: ' + (data.base_dev || '—'));
		cn.setText(refs.online, (data.online_count || 0) + ' / ' + (data.total_count || 0) + (data.online_v6_count > 0 ? (' · v6:' + data.online_v6_count) : ''));
		cn.setText(refs.rate, '↓' + cn.fmtRate(data.total_rx_mbps) + ' / ↑' + cn.fmtRate(data.total_tx_mbps));
		cn.setText(refs.traffic, (t.phase || 'off') + (t.active_lines ? '(' + t.active_lines + ')' : '') + ' · ' + (data.daemon_running ? '运行中' : '已停'));

		var alertsSig = JSON.stringify([data.globals && data.globals.require_https, window.location.protocol, t.offload, data.portal_select]);
		if (alertsSig !== refs.alertsSig) {
			refs.alertsSig = alertsSig;
			cn.fill(refs.alerts, buildAlerts(data));
		}

		var accounts = data.accounts || [];
		var accSig = JSON.stringify(accounts);
		if (accSig !== refs.accSig) {
			refs.accSig = accSig;
			refs.accSection.style.display = accounts.length ? '' : 'none';
			cn.fill(refs.accBody, accountRows(accounts));
		}

		syncLines(refs, data.lines || []);
	}
});
