'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var callStatus = rpc.declare({ object: 'luci.campusnet', method: 'status' });
var callLogin = rpc.declare({ object: 'luci.campusnet', method: 'login', params: ['iface'] });
var callLogout = rpc.declare({ object: 'luci.campusnet', method: 'logout', params: ['iface'] });
var callSelfOnline = rpc.declare({ object: 'luci.campusnet', method: 'self_online', params: ['iface'] });
var callKickSession = rpc.declare({ object: 'luci.campusnet', method: 'kick_session', params: ['iface', 'sessionid'] });
var callKickAndLogin = rpc.declare({ object: 'luci.campusnet', method: 'kick_and_login', params: ['iface'] });
var callPause = rpc.declare({ object: 'luci.campusnet', method: 'pause_line', params: ['iface', 'do_logout'] });
var callResume = rpc.declare({ object: 'luci.campusnet', method: 'resume_line', params: ['iface'] });
var callRenewDhcp = rpc.declare({ object: 'luci.campusnet', method: 'renew_dhcp', params: ['iface'] });
var callPairSlot = rpc.declare({ object: 'luci.campusnet', method: 'pair_slot', params: ['src_iface'] });
var callLoginAll = rpc.declare({ object: 'luci.campusnet', method: 'login_all' });
var callTrafficSync = rpc.declare({ object: 'luci.campusnet', method: 'traffic_sync' });
var callSelectPortal = rpc.declare({ object: 'luci.campusnet', method: 'select_portal', params: ['client', 'iface'] });
var callClearPortal = rpc.declare({ object: 'luci.campusnet', method: 'clear_portal' });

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

function terminalBadge(term) {
	if (term === 'mobile') {
		return E('span', {
			style: 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;color:#fff;background:#7c3aed;font-weight:500'
		}, '📱 手机');
	}
	return E('span', {
		style: 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;color:#fff;background:#0284c7;font-weight:500'
	}, '💻 电脑');
}

function statusBadge(st) {
	var map = {
		online: ['#16a34a', '在线'],
		online_no_net: ['#d97706', '在线(无外网)'],
		confirming: ['#d97706', '确认中'],
		scheduled: ['#2563eb', '错峰排队'],
		signing: ['#2563eb', '认证中'],
		paused: ['#64748b', '已暂停'],
		wrong_path: ['#d97706', '防串线拦截'],
		auth_error: ['#dc2626', '密码错误'],
		account_error: ['#dc2626', '账号异常'],
		captcha: ['#dc2626', '需验证码'],
		no_credentials: ['#6b7280', '未配凭据'],
		not_ready: ['#6b7280', '未就绪'],
		offline: ['#dc2626', '离线'],
	};
	var item = map[st] || ['#6b7280', st || '未知'];
	return E('span', {
		style: 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;color:#fff;background:' + item[0]
	}, item[1]);
}

function slotPill(icon, label, slot, companionIface) {
	if (!slot) {
		var nodes = [
			E('span', {
				style: 'display:inline-block;padding:2px 8px;margin-right:4px;border-radius:6px;font-size:12px;background:#e5e7eb;color:#374151'
			}, icon + ' ' + label + ': 空闲')
		];
		if (companionIface) {
			nodes.push(E('button', {
				class: 'btn cbi-button cbi-button-add',
				style: 'padding:1px 7px;font-size:11px;margin-right:8px',
				title: '自动复制该账号的加密凭据并创建配套虚拟线路',
				click: function () {
					if (!confirm('一键为该账号新增「' + label + '」配套虚拟线路（自动复用已加密保存的密码）？')) return;
					callPairSlot(companionIface).then(function (r) {
						if (r && r.ok) {
							ui.addNotification(null, E('p', '已一键配对 ' + label + ' 线路 ' + r.iface + ' (' + r.dev + ')'));
							window.location.reload();
						} else {
							ui.addNotification(null, E('p', r?.error || '配对失败'), 'error');
						}
					});
				}
			}, '+ 配对' + label));
		}
		return E('span', {}, nodes);
	}
	var ok = slot.auth_status === 'online' || slot.mwan3 === 'online';
	return E('span', {
		style: 'display:inline-block;padding:2px 8px;margin-right:8px;border-radius:6px;font-size:12px;color:#fff;background:' + (ok ? '#16a34a' : '#d97706')
	}, icon + ' ' + label + ': ' + slot.iface + (ok ? ' (在线)' : ' (' + (slot.auth_status || '离线') + ')'));
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () { return callStatus(); },

	render: function (data) {
		var container = E('div', { class: 'cbi-map' });
		this.draw(container, data);
		poll.add(L.bind(function () {
			if (document.hidden) return Promise.resolve();
			return callStatus().then(L.bind(function (fresh) {
				if (fresh && fresh.ok) this.draw(container, fresh);
			}, this));
		}, this), 10);
		return container;
	},

	draw: function (container, data) {
		container.innerHTML = '';
		var t = data.traffic || {};
		var offload = t.offload || {};
		var ps = data.portal_select;

		container.appendChild(E('h2', {}, 'CampusNet 聚合 v' + (data.version || '3.0.0') + ' · 运行概览'));
		container.appendChild(E('div', { class: 'cbi-map-descr' },
			'OpenWrt / ImmortalWrt 25.12 原生事件驱动架构（ucode + uloop + rtnl + mwan3-nft + CAKE ' +
			(data.globals?.cake_diffserv || 'diffserv4') + ' ' + (data.globals?.cake_rtt || '30ms') + '）· 门户: ' +
			(data.globals?.portal || '—') + ' · 主物理 WAN: ' + (data.base_dev || '—')));

		if (data.globals?.require_https && window.location.protocol !== 'https:') {
			container.appendChild(E('div', { class: 'alert-message warning' },
				'安全提示：当前正通过明文 HTTP 访问 LuCI，建议切换为 HTTPS 访问以保护路由器管理会话与账号凭据。'));
		}

		if (offload.active) {
			container.appendChild(E('div', { class: 'alert-message warning' },
				'检测到防火墙已开启 Flow Offloading（' +
				(offload.hardware ? '硬件加速' : '软件加速') +
				'），可能绕过 CAKE 队列或 TCP 加权均衡。如出现限速/均衡不生效，请在「网络 → 防火墙」中关闭 Flow Offloading。'));
		}

		if (ps) {
			container.appendChild(E('div', { class: 'alert-message notice', style: 'display:flex;justify-content:space-between;align-items:center' }, [
				E('span', {}, '临时门户选路生效中：本机 ' + ps.client + ' 访问 http://' + ps.portal + '/ 将强制走线路 ' + ps.iface + '（路由表 ' + ps.table + '）'),
				E('button', {
					class: 'btn cbi-button',
					click: function () {
						callClearPortal().then(function (r) {
							if (r && r.ok === false) {
								ui.addNotification(null, E('p', r.error || '恢复默认门户选路失败'), 'error');
							} else {
								ui.addNotification(null, E('p', '已恢复默认门户选路'));
							}
						});
					}
				}, '立即恢复')
			]));
		}

		var summary = E('div', {
			style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:12px 0;'
		}, [
			E('div', { class: 'cbi-section', style: 'padding:12px;margin:0' }, [
				E('div', { style: 'font-size:12px;opacity:.7' }, '在线线路 (v4 / v6)'),
				E('div', { style: 'font-size:24px;font-weight:600' }, (data.online_count || 0) + ' / ' + (data.total_count || 0) + (data.online_v6_count > 0 ? (' · v6:' + data.online_v6_count) : ''))
			]),
			E('div', { class: 'cbi-section', style: 'padding:12px;margin:0' }, [
				E('div', { style: 'font-size:12px;opacity:.7' }, '实时聚合吞吐 (下/上)'),
				E('div', { style: 'font-size:20px;font-weight:600' }, '↓' + fmtRate(data.total_rx_mbps) + ' / ↑' + fmtRate(data.total_tx_mbps))
			]),
			E('div', { class: 'cbi-section', style: 'padding:12px;margin:0' }, [
				E('div', { style: 'font-size:12px;opacity:.7' }, '流控 / 并行守护'),
				E('div', { style: 'font-size:18px;font-weight:600' }, (t.phase || 'off') + (t.active_lines ? '(' + t.active_lines + ')' : '') + ' · ' + (data.daemon_running ? '运行中' : '已停'))
			]),
			E('div', { class: 'cbi-section', style: 'padding:12px;margin:0;display:flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
				E('button', {
					class: 'btn cbi-button cbi-button-action',
					click: function () {
						callLoginAll().then(function () { ui.addNotification(null, E('p', '已触发全线并行检查与认证')); });
					}
				}, '全线重检'),
				E('button', {
					class: 'btn cbi-button',
					click: function () {
						callTrafficSync().then(function () { ui.addNotification(null, E('p', '已同步 nftables / CAKE 规则')); });
					}
				}, '同步流控')
			])
		]);
		container.appendChild(summary);

		// Per-account 1-phone + 1-desktop quota overview with 1-click pairing!
		var accounts = data.accounts || [];
		if (accounts.length > 0) {
			var accRows = accounts.map(function (a) {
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
						click: function () {
							ui.showModal('自服务实时在线列表 · ' + a.account_full, [E('p', '正在查询自服务系统...')]);
							callSelfOnline(sampleIface).then(function (r) {
								if (!r || !r.ok) {
									ui.showModal('查询失败', [
										E('p', r?.error || '无法查询自服务'),
										E('div', { class: 'right' }, E('button', { class: 'btn', click: ui.hideModal }, '关闭'))
									]);
									return;
								}
								var srows = (r.sessions || []).map(function (s) {
									return E('tr', { class: 'tr' }, [
										E('td', { class: 'td' }, s.ip || '—'),
										E('td', { class: 'td' }, s.mac || '—'),
										E('td', { class: 'td' }, s.terminal_raw || s.terminal || '—'),
										E('td', { class: 'td' }, E('button', {
											class: 'btn cbi-button-remove',
											click: function () {
												callKickSession(sampleIface, s.sessionid).then(function (kr) {
													ui.hideModal();
													ui.addNotification(null, E('p', kr && kr.ok ? ('已从自服务注销 ' + s.ip) : (kr?.error || '注销失败')));
												});
											}
										}, '踢下线'))
									]);
								});
								ui.showModal('自服务实时在线列表 · ' + a.account_full, [
									srows.length ? E('table', { class: 'table' }, [
										E('tr', { class: 'tr table-titles' }, [
											E('th', { class: 'th' }, 'IP 地址'),
											E('th', { class: 'th' }, 'MAC'),
											E('th', { class: 'th' }, '学校实测终端类型'),
											E('th', { class: 'th' }, '操作')
										]),
										...srows
									]) : E('p', '该账号当前在自服务系统中无在线设备。'),
									E('div', { class: 'right', style: 'margin-top:10px' }, E('button', { class: 'btn', click: ui.hideModal }, '关闭'))
								]);
							});
						}
					}, '查自服务') : E('span'))
				]);
			});
			container.appendChild(E('div', { class: 'cbi-section' }, [
				E('h3', {}, '账号终端额度总览（每人限 1 台电脑 + 1 台手机 · 支持一键配对 & 自服务实查）'),
				E('table', { class: 'table' }, [
					E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, '归属人'),
						E('th', { class: 'th' }, '校园网账号'),
						E('th', { class: 'th' }, '终端名额占用情况'),
						E('th', { class: 'th' }, '自服务')
					]),
					...accRows
				])
			]));
		}

		// Per-line detailed table
		var rows = (data.lines || []).map(function (l) {
			var whoNodes = [];
			if (l.owner) whoNodes.push(E('strong', { style: 'margin-right:6px' }, l.owner));
			whoNodes.push(E('span', {}, l.account_full || '未配置账号'));
			if (l.online_uid) {
				whoNodes.push(E('div', {
					style: 'font-size:11px;margin-top:2px;color:' + (l.mismatch ? '#dc2626' : '#15803d')
				}, '实测在线: ' + l.online_uid + (l.mismatch ? ' ⚠与配置不符' : '')));
			}

			var termNodes = [terminalBadge(l.online_terminal || l.terminal)];
			if (l.online_terminal && l.online_terminal !== l.terminal) {
				termNodes.push(E('div', { style: 'font-size:11px;color:#d97706;margin-top:2px' }, '配置为: ' + (l.terminal === 'mobile' ? '手机' : '电脑')));
			}

			var cakeDown = l.cake_down ? ('↓丢' + l.cake_down.drops) : '↓—';
			var cakeUp = l.cake_up ? ('↑丢' + l.cake_up.drops) : '↑—';
			var latMs = l.mwan3_latency_ms || l.rtt_ms || 0;
			var rttText = latMs > 0 ? (' · ' + latMs + 'ms' + (l.mwan3_loss_pct > 0 ? ('/' + l.mwan3_loss_pct + '%丢') : '')) : '';
			var v6Tag = l.mwan3_v6 === 'online' ? ' · v6✓' : '';
			var isPaused = !l.auto_reauth || !l.enabled;

			return E('tr', { class: 'tr' }, [
				E('td', { class: 'td' }, [E('strong', {}, l.iface), E('div', { style: 'font-size:11px;opacity:.7' }, (l.dev || '—') + ' · ' + fmtUptime(l.uptime))]),
				E('td', { class: 'td' }, [l.ip || '—', E('div', { style: 'font-size:11px;opacity:.65' }, (l.mwan3 || '—') + rttText + v6Tag)]),
				E('td', { class: 'td' }, whoNodes),
				E('td', { class: 'td' }, termNodes),
				E('td', { class: 'td' }, [statusBadge(l.auth_status), E('div', { style: 'font-size:11px;opacity:.75;margin-top:2px' }, l.auth_msg || '')]),
				E('td', { class: 'td' }, [
					E('div', {}, '↓' + fmtRate(l.rx_mbps) + ' / ↑' + fmtRate(l.tx_mbps)),
					E('div', { style: 'font-size:11px;opacity:.65' }, '累计 ↓' + fmtBytes(l.rx_bytes))
				]),
				E('td', { class: 'td' }, [
					E('div', {}, l.down_mbit + '/' + l.up_mbit + 'M (w' + l.weight + ')'),
					E('div', { style: 'font-size:11px;opacity:.65' }, 'CAKE ' + cakeDown + ' ' + cakeUp)
				]),
				E('td', { class: 'td' }, E('div', { style: 'display:flex;gap:4px;flex-wrap:wrap' }, [
					E('button', {
						class: 'btn cbi-button cbi-button-apply',
						click: function () {
							callLogin(l.iface).then(function (r) {
								ui.addNotification(null, E('p', l.iface + ': ' + (r.msg || r.error || (r.ok ? '已认证' : '失败'))));
							});
						}
					}, '认证'),
					E('button', {
						class: 'btn cbi-button cbi-button-action',
						title: '先通过自服务踢出同终端类型的旧设备，再立刻重新认证本线',
						click: function () {
							if (!confirm('通过自服务踢出「' + (l.terminal === 'mobile' ? '手机/移动终端' : '电脑/PC') + '」冲突旧设备并立刻重登 ' + l.iface + '？')) return;
							callKickAndLogin(l.iface).then(function (r) {
								ui.addNotification(null, E('p', l.iface + ': ' + (r.msg || r.error || (r.ok ? '成功' : '失败'))));
							});
						}
					}, '踢旧重登'),
					isPaused ? E('button', {
						class: 'btn cbi-button cbi-button-action',
						click: function () {
							callResume(l.iface).then(function (r) {
								ui.addNotification(null, E('p', l.iface + ': ' + (r.msg || '已恢复')));
							});
						}
					}, '恢复') : E('button', {
						class: 'btn cbi-button',
						title: '注销该线路并暂停自动重连（方便室友临时拿回名额）',
						click: function () {
							if (!confirm('注销 ' + l.iface + ' 并暂停自动重连？（可随时点「恢复」重新上线）')) return;
							callPause(l.iface, true).then(function (r) {
								ui.addNotification(null, E('p', l.iface + ': ' + (r.msg || '已暂停')));
							});
						}
					}, '注销并暂停'),
					E('button', {
						class: 'btn cbi-button',
						title: '触发 DHCP 续期（无 IPv4 时使用）',
						click: function () {
							callRenewDhcp(l.iface).then(function (r) {
								ui.addNotification(null, E('p', l.iface + ': ' + (r.msg || '已续期')));
							});
						}
					}, 'DHCP'),
					E('button', {
						class: 'btn cbi-button',
						title: '临时将本机访问认证门户的流量指向该线路（20分钟自动恢复）',
						click: function () {
							var ip = prompt('请输入你当前电脑/手机的局域网 IP（例如 192.168.1.100），20分钟后自动恢复：');
							if (!ip) return;
							callSelectPortal(ip.trim(), l.iface).then(function (r) {
								if (r && r.ok) {
									ui.addNotification(null, E('p', '已生效！现在可直接打开 http://' + r.portal + '/ 操作线路 ' + l.iface));
								} else {
									ui.addNotification(null, E('p', r?.error || '设置失败'), 'error');
								}
							});
						}
					}, '门户')
				]))
			]);
		});

		container.appendChild(E('div', { class: 'cbi-section' }, [
			E('h3', {}, '线路实时明细（谁在登录 · 手机/电脑 · 延迟与速率）'),
			E('table', { class: 'table' }, [
				E('tr', { class: 'tr table-titles' }, [
					E('th', { class: 'th' }, '接口 / 时长'),
					E('th', { class: 'th' }, 'IPv4 / RTT'),
					E('th', { class: 'th' }, '归属人 / 账号'),
					E('th', { class: 'th' }, '终端类型'),
					E('th', { class: 'th' }, '认证状态'),
					E('th', { class: 'th' }, '实时速率'),
					E('th', { class: 'th' }, '限速 / CAKE'),
					E('th', { class: 'th' }, '操作')
				]),
				...rows
			])
		]));
	}
});
