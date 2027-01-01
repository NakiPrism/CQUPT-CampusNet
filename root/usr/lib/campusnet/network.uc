// Dynamic dual-stack MACVLAN + fw4 zone + mwan3-nft manager v3.0.0.
// - Non-disruptive add/delete (uses targeted ubus/mwan3 ifup/ifdown instead of global mwan3 restart)
// - Defaults to MACVLAN mode `vepa` + random locally-administered MAC + optional companion IPv6 multi-WAN
// - Configures mwan3-nft `check_quality=1` (latency/loss automatic degradation protection)
// - One-click import of existing mwan3/network IPv4 WAN interfaces
import * as fs from 'fs';
import { cursor } from 'uci';
import {
	to_str, rand_int, discover_base_device, exec_cmd, shell_quote,
	is_safe_iface, is_safe_dev, is_valid_mac, normalize_mac_colon,
	normalize_mac_raw, list_mwan3_status_fast, log_msg
} from './common.uc';

const BACKUP_DIR = '/var/run/campusnet/uci-backup';

function backup_configs() {
	exec_cmd('mkdir -p ' + shell_quote(BACKUP_DIR) + ' && chmod 700 ' + shell_quote(BACKUP_DIR));
	for (let name in [ 'network', 'firewall', 'mwan3' ]) {
		let raw = fs.readfile('/etc/config/' + name);
		if (raw != null) fs.writefile(BACKUP_DIR + '/' + name, raw);
	}
}

function restore_configs() {
	for (let name in [ 'network', 'firewall', 'mwan3' ]) {
		let raw = fs.readfile(BACKUP_DIR + '/' + name);
		if (raw != null) fs.writefile('/etc/config/' + name, raw);
	}
}

// Re-apply the restored configuration to every runtime consumer (not only netifd).
function reload_runtime() {
	exec_cmd('ubus call network reload');
	exec_cmd('/etc/init.d/firewall reload');
	exec_cmd('/etc/init.d/mwan3 reload');
}

function find_default_rule(ctx) {
	if (ctx.get('mwan3', 'default_rule_v4') == 'rule') return 'default_rule_v4';
	if (ctx.get('mwan3', 'default_rule') == 'rule') return 'default_rule';
	let found = null;
	ctx.foreach('mwan3', 'rule', (s) => {
		if (!found && (s.dest_ip == '0.0.0.0/0' || !s.dest_ip) && s.use_policy) {
			found = s['.name'];
		}
	});
	return found;
}

function ensure_mwan3_base(ctx, globals) {
	let changed = false;
	if (!ctx.get('mwan3', 'globals')) {
		ctx.set('mwan3', 'globals', 'globals');
		changed = true;
	}
	if (!ctx.get('mwan3', 'globals', 'mmx_mask')) {
		ctx.set('mwan3', 'globals', 'mmx_mask', '0x3F00');
		changed = true;
	}
	let bypass = ctx.get('mwan3', 'globals', 'bypass_network');
	if (!bypass) {
		ctx.set('mwan3', 'globals', 'bypass_network', [
			globals.portal + '/32', '192.168.200.0/24', '172.16.0.0/12', '202.202.32.0/24', '222.177.140.0/24'
		]);
		changed = true;
	}
	let pol = globals.mwan3_policy || 'balanced';
	if (!ctx.get('mwan3', pol)) {
		ctx.set('mwan3', pol, 'policy');
		ctx.set('mwan3', pol, 'last_resort', 'default');
		changed = true;
	}
	let drule = find_default_rule(ctx);
	if (!drule) {
		ctx.set('mwan3', 'default_rule_v4', 'rule');
		ctx.set('mwan3', 'default_rule_v4', 'dest_ip', '0.0.0.0/0');
		ctx.set('mwan3', 'default_rule_v4', 'proto', 'all');
		ctx.set('mwan3', 'default_rule_v4', 'sticky', '0');
		ctx.set('mwan3', 'default_rule_v4', 'use_policy', pol);
		changed = true;
	}
	// Ensure portal and self-service bypass rules sit ahead of default_rule (works on both mwan3 & mwan3-nft)
	if (!ctx.get('mwan3', 'campus_portal')) {
		ctx.set('mwan3', 'campus_portal', 'rule');
		ctx.set('mwan3', 'campus_portal', 'dest_ip', '192.168.200.0/24');
		ctx.set('mwan3', 'campus_portal', 'proto', 'all');
		ctx.set('mwan3', 'campus_portal', 'use_policy', 'default');
		ctx.reorder('mwan3', 'campus_portal', 1);
		changed = true;
	}
	if (!ctx.get('mwan3', 'campus_self')) {
		ctx.set('mwan3', 'campus_self', 'rule');
		ctx.set('mwan3', 'campus_self', 'dest_ip', '202.202.32.0/24');
		ctx.set('mwan3', 'campus_self', 'proto', 'all');
		ctx.set('mwan3', 'campus_self', 'use_policy', 'default');
		ctx.reorder('mwan3', 'campus_self', 2);
		changed = true;
	}
	return changed;
}

function next_free_slot(globals) {
	let ctx = cursor();
	let used_ifaces = {};
	let used_devs = {};
	ctx.foreach('network', 'interface', (s) => {
		used_ifaces[s['.name']] = true;
		if (s.device) used_devs[s.device] = true;
	});
	ctx.foreach('network', 'device', (s) => {
		if (s.name) used_devs[s.name] = true;
	});
	ctx.foreach('campusnet', 'line', (s) => {
		used_ifaces[s.iface || s['.name']] = true;
		if (s.device) used_devs[s.device] = true;
	});
	let max_n = globals.max_lines || 20;
	for (let i = 1; i <= max_n; i++) {
		let iface = globals.vwan_prefix + to_str(i + 1);
		let dev = globals.macvlan_prefix + to_str(i);
		if (!used_ifaces[iface] && !used_devs[dev] && !fs.stat('/sys/class/net/' + dev)) {
			return { idx: i, iface, dev };
		}
	}
	return null;
}

function next_free_metric(ctx) {
	let used = {};
	ctx.foreach('network', 'interface', (s) => {
		if (s.metric) used[to_str(s.metric)] = true;
	});
	for (let m = 20; m < 240; m++) {
		if (!used[to_str(m)]) return to_str(m);
	}
	return '100';
}

function ensure_wan_zone(ctx, iface) {
	let zone_name = null;
	ctx.foreach('firewall', 'zone', (s) => {
		if (!zone_name && s.name == 'wan') zone_name = s['.name'];
	});
	if (zone_name) {
		let nets = ctx.get('firewall', zone_name, 'network') || [];
		if (type(nets) == 'string') nets = split(trim(nets), /[ \t]+/);
		if (index(nets, iface) < 0) {
			push(nets, iface);
			ctx.set('firewall', zone_name, 'network', nets);
		}
		return true;
	}
	return false;
}

function remove_from_wan_zone(ctx, iface) {
	ctx.foreach('firewall', 'zone', (s) => {
		if (s.name != 'wan') return;
		let nets = s.network || [];
		if (type(nets) == 'string') nets = split(trim(nets), /[ \t]+/);
		let next = filter(nets, (n) => n != iface);
		if (length(next) != length(nets)) {
			ctx.set('firewall', s['.name'], 'network', next);
		}
	});
}

// Generate cryptographically random locally-administered unicast MAC (02:ca:xx:xx:xx:xx)
function gen_mac() {
	return sprintf('02:ca:%02x:%02x:%02x:%02x', rand_int(256), rand_int(256), rand_int(256), rand_int(256));
}

// Only MACVLAN devices created by this plugin have a `cn_<dev>` device section.
// Physical WAN / imported legacy interfaces cannot be relocked through it.
function line_mac_supported(iface) {
	if (!is_safe_iface(iface)) return false;
	let ctx = cursor();
	let dev = ctx.get('network', iface, 'device') || '';
	if (!dev || !is_safe_dev(dev)) return false;
	return ctx.get('network', 'cn_' + dev) == 'device';
}

function set_line_mac(iface, mac) {
	if (!is_safe_iface(iface) || !is_valid_mac(mac)) return false;
	if (!line_mac_supported(iface)) return false;
	let norm = normalize_mac_colon(mac);
	let ctx = cursor();
	let dev = ctx.get('network', iface, 'device') || '';
	let dev_sec = 'cn_' + dev;
	ctx.set('network', dev_sec, 'macaddr', norm);
	ctx.commit('network');
	exec_cmd('ubus call network reload');
	return true;
}

// Build the IPv4 MACVLAN device/interface, wan zone membership and mwan3
// interface/member/policy sections in their original order. Returns the
// allocated metric, or null when the firewall wan zone is missing.
function write_v4_line_config(ctx, globals, iface, dev, base_dev, mac, pol, member, weight) {
	let dev_sec = 'cn_' + dev;
	ctx.set('network', dev_sec, 'device');
	ctx.set('network', dev_sec, 'name', dev);
	ctx.set('network', dev_sec, 'type', 'macvlan');
	ctx.set('network', dev_sec, 'ifname', base_dev);
	ctx.set('network', dev_sec, 'mode', globals.macvlan_mode || 'vepa');
	ctx.set('network', dev_sec, 'macaddr', mac);
	ctx.set('network', dev_sec, 'campusnet', '1');

	let metric = next_free_metric(ctx);
	ctx.set('network', iface, 'interface');
	ctx.set('network', iface, 'device', dev);
	ctx.set('network', iface, 'proto', 'dhcp');
	ctx.set('network', iface, 'metric', metric);
	ctx.set('network', iface, 'peerdns', '0');
	ctx.set('network', iface, 'sendclientid', 'hardware');
	ctx.set('network', iface, 'campusnet', '1');

	if (!ensure_wan_zone(ctx, iface)) return null;

	ctx.set('mwan3', iface, 'interface');
	ctx.set('mwan3', iface, 'enabled', '1');
	ctx.set('mwan3', iface, 'family', 'ipv4');
	ctx.set('mwan3', iface, 'track_method', globals.mwan3_track_method || 'httping');
	ctx.set('mwan3', iface, 'track_ip', globals.mwan3_track_ip);
	ctx.set('mwan3', iface, 'reliability', '1');
	ctx.set('mwan3', iface, 'count', '1');
	ctx.set('mwan3', iface, 'size', '56');
	ctx.set('mwan3', iface, 'timeout', '5');
	ctx.set('mwan3', iface, 'interval', '10');
	ctx.set('mwan3', iface, 'failure_interval', '5');
	ctx.set('mwan3', iface, 'recovery_interval', '5');
	ctx.set('mwan3', iface, 'down', '6');
	ctx.set('mwan3', iface, 'up', '2');
	ctx.set('mwan3', iface, 'httping_ssl', '0');
	ctx.set('mwan3', iface, 'initial_state', 'offline');
	ctx.set('mwan3', iface, 'check_quality', '1');
	ctx.set('mwan3', iface, 'failure_latency', '400');
	ctx.set('mwan3', iface, 'recovery_latency', '200');
	ctx.set('mwan3', iface, 'failure_loss', '40');
	ctx.set('mwan3', iface, 'recovery_loss', '10');
	ctx.set('mwan3', iface, 'campusnet', '1');

	ctx.set('mwan3', member, 'member');
	ctx.set('mwan3', member, 'interface', iface);
	ctx.set('mwan3', member, 'metric', '1');
	ctx.set('mwan3', member, 'weight', to_str(weight));

	let members = ctx.get('mwan3', pol, 'use_member') || [];
	if (type(members) == 'string') members = split(trim(members), /[ \t]+/);
	if (index(members, member) < 0) push(members, member);
	ctx.set('mwan3', pol, 'use_member', members);
	return metric;
}

// Optional companion IPv6 multi-WAN interface (<iface>_6) with unique DUID-LL
// & SADR coexistence. Returns the created v6 interface name.
function write_v6_line_config(ctx, iface, dev, mac, weight, metric) {
	let v6_iface = iface + '_6';
	let duid = '00030001' + normalize_mac_raw(mac);
	let m6 = int(metric) + 100;
	ctx.set('network', v6_iface, 'interface');
	ctx.set('network', v6_iface, 'device', dev);
	ctx.set('network', v6_iface, 'proto', 'dhcpv6');
	ctx.set('network', v6_iface, 'reqaddress', 'try');
	ctx.set('network', v6_iface, 'reqprefix', 'no');
	ctx.set('network', v6_iface, 'sourcefilter', '1');
	ctx.set('network', v6_iface, 'peerdns', '0');
	ctx.set('network', v6_iface, 'clientid', duid);
	ctx.set('network', v6_iface, 'metric', to_str(m6));
	ctx.set('network', v6_iface, 'campusnet', '1');

	ensure_wan_zone(ctx, v6_iface);

	let v6_member = v6_iface + '_m1_w' + to_str(weight);
	ctx.set('mwan3', v6_iface, 'interface');
	ctx.set('mwan3', v6_iface, 'enabled', '1');
	ctx.set('mwan3', v6_iface, 'family', 'ipv6');
	ctx.set('mwan3', v6_iface, 'track_method', 'ping');
	// `2402:4e00::` is unreachable from the campus IPv6 network (100% loss); use the
	// IPv6-reachable baidu target (0% loss on every line) as the second probe instead.
	ctx.set('mwan3', v6_iface, 'track_ip', [ '2400:3200::1', 'www.baidu.com' ]);
	ctx.set('mwan3', v6_iface, 'reliability', '1');
	ctx.set('mwan3', v6_iface, 'count', '2');
	ctx.set('mwan3', v6_iface, 'size', '56');
	ctx.set('mwan3', v6_iface, 'timeout', '3');
	ctx.set('mwan3', v6_iface, 'interval', '15');
	ctx.set('mwan3', v6_iface, 'failure_interval', '5');
	ctx.set('mwan3', v6_iface, 'recovery_interval', '5');
	ctx.set('mwan3', v6_iface, 'down', '5');
	ctx.set('mwan3', v6_iface, 'up', '2');
	ctx.set('mwan3', v6_iface, 'initial_state', 'offline');
	ctx.set('mwan3', v6_iface, 'check_quality', '1');
	ctx.set('mwan3', v6_iface, 'failure_latency', '350');
	ctx.set('mwan3', v6_iface, 'recovery_latency', '150');
	ctx.set('mwan3', v6_iface, 'failure_loss', '40');
	ctx.set('mwan3', v6_iface, 'recovery_loss', '10');
	ctx.set('mwan3', v6_iface, 'snat6', '1');
	ctx.set('mwan3', v6_iface, 'campusnet', '1');

	ctx.set('mwan3', v6_member, 'member');
	ctx.set('mwan3', v6_member, 'interface', v6_iface);
	ctx.set('mwan3', v6_member, 'metric', '1');
	ctx.set('mwan3', v6_member, 'weight', to_str(weight));

	if (!ctx.get('mwan3', 'balanced6')) {
		ctx.set('mwan3', 'balanced6', 'policy');
		ctx.set('mwan3', 'balanced6', 'last_resort', 'default');
	}
	let m6_list = ctx.get('mwan3', 'balanced6', 'use_member') || [];
	if (type(m6_list) == 'string') m6_list = split(trim(m6_list), /[ \t]+/);
	if (index(m6_list, v6_member) < 0) push(m6_list, v6_member);
	ctx.set('mwan3', 'balanced6', 'use_member', m6_list);

	if (!ctx.get('mwan3', 'default_rule_v6')) {
		ctx.set('mwan3', 'default_rule_v6', 'rule');
		ctx.set('mwan3', 'default_rule_v6', 'family', 'ipv6');
		ctx.set('mwan3', 'default_rule_v6', 'dest_ip', '::/0');
		ctx.set('mwan3', 'default_rule_v6', 'proto', 'all');
		ctx.set('mwan3', 'default_rule_v6', 'sticky', '0');
		ctx.set('mwan3', 'default_rule_v6', 'use_policy', 'balanced6');
	}
	return v6_iface;
}

// Remove the IPv4 mwan3 member(s) of one line from its policy and disable the
// mwan3 interface (kept instead of deleted to avoid shifting live slots).
function detach_v4_members(ctx, policy, iface) {
	let members_to_del = [];
	ctx.foreach('mwan3', 'member', (s) => {
		if (s.interface == iface) push(members_to_del, s['.name']);
	});
	let pol_members = ctx.get('mwan3', policy, 'use_member') || [];
	if (type(pol_members) == 'string') pol_members = split(trim(pol_members), /[ \t]+/);
	let next_pol = filter(pol_members, (m) => index(members_to_del, m) < 0);
	ctx.set('mwan3', policy, 'use_member', next_pol);
	for (let m in members_to_del) ctx.delete('mwan3', m);

	if (ctx.get('mwan3', iface)) {
		ctx.set('mwan3', iface, 'enabled', '0');
	}
}

// Tear down the companion IPv6 interface (<iface>_6) if created by campusnet.
function detach_v6_companion(ctx, iface) {
	let v6_iface = iface + '_6';
	if (ctx.get('network', v6_iface, 'campusnet') == '1') {
		exec_cmd('mwan3 ifdown ' + shell_quote(v6_iface));
		exec_cmd('ubus call network.interface.' + shell_quote(v6_iface) + ' down');
		let v6_del = [];
		ctx.foreach('mwan3', 'member', (s) => {
			if (s.interface == v6_iface) push(v6_del, s['.name']);
		});
		let pol6 = ctx.get('mwan3', 'balanced6', 'use_member') || [];
		if (type(pol6) == 'string') pol6 = split(trim(pol6), /[ \t]+/);
		if (length(pol6) > 0) {
			ctx.set('mwan3', 'balanced6', 'use_member', filter(pol6, (m) => index(v6_del, m) < 0));
		}
		for (let m in v6_del) ctx.delete('mwan3', m);
		if (ctx.get('mwan3', v6_iface)) ctx.set('mwan3', v6_iface, 'enabled', '0');
		remove_from_wan_zone(ctx, v6_iface);
		ctx.delete('network', v6_iface);
	}
}

function add_virtual_line(globals, opts) {
	let base_dev = discover_base_device(globals);
	if (!is_safe_dev(base_dev) || !fs.stat('/sys/class/net/' + base_dev)) {
		return { ok: false, error: '未找到有效的物理主 WAN 设备: ' + base_dev };
	}
	let slot = next_free_slot(globals);
	if (!slot) {
		return { ok: false, error: '已达到最大线路数量限制' };
	}
	let iface = opts.iface && is_safe_iface(opts.iface) ? opts.iface : slot.iface;
	let dev = opts.dev && is_safe_dev(opts.dev) ? opts.dev : slot.dev;
	let weight = int(opts.weight || 1);
	if (weight < 1 || weight > 100) weight = 1;
	let mac = (opts.mac && is_valid_mac(opts.mac)) ? normalize_mac_colon(opts.mac) : gen_mac();
	let pol = globals.mwan3_policy || 'balanced';
	let member = iface + '_m1_w' + to_str(weight);

	backup_configs();
	let ctx = cursor();
	try {
		ensure_mwan3_base(ctx, globals);

		let metric = write_v4_line_config(ctx, globals, iface, dev, base_dev, mac, pol, member, weight);
		if (!metric) die('未找到 firewall wan 区域');

		// Optional companion IPv6 multi-WAN interface (<iface>_6) with unique DUID-LL & SADR coexistence
		let v6_iface = null;
		if (globals.ipv6_multiwan) {
			v6_iface = write_v6_line_config(ctx, iface, dev, mac, weight, metric);
		}

		ctx.commit('network');
		ctx.commit('firewall');
		ctx.commit('mwan3');

		// Bring up new interface(s) and reload mwan3 so mwan3track picks up the new section
		exec_cmd('ubus call network reload');
		exec_cmd('ubus call network.interface.' + shell_quote(iface) + ' up');
		if (v6_iface) exec_cmd('ubus call network.interface.' + shell_quote(v6_iface) + ' up');
		exec_cmd('/etc/init.d/firewall reload');
		exec_cmd('/etc/init.d/mwan3 reload');
		exec_cmd('mwan3 ifup ' + shell_quote(iface));
		if (v6_iface) exec_cmd('mwan3 ifup ' + shell_quote(v6_iface));

		// Only report success once netifd has really created the MACVLAN device.
		let created = false;
		for (let i = 0; i < 15; i++) {
			if (fs.stat('/sys/class/net/' + dev)) { created = true; break; }
			sleep(200);
		}
		if (!created) die('接口设备 ' + dev + ' 未创建');

		log_msg('info', sprintf('已无感添加虚拟线路 %s (%s -> %s, mode=%s, mac=%s%s)', iface, dev, base_dev, globals.macvlan_mode || 'vepa', mac, v6_iface ? (', +IPv6 ' + v6_iface) : ''));
		return { ok: true, iface, v6_iface, dev, base_dev, weight, mac };
	} catch (e) {
		restore_configs();
		reload_runtime();
		log_msg('error', '添加虚拟线路失败并已回滚: ' + to_str(e));
		return { ok: false, error: '添加失败并已回滚: ' + to_str(e) };
	}
}

function delete_virtual_line(globals, iface) {
	if (!is_safe_iface(iface) || iface == globals.base_iface || iface == 'wan') {
		return { ok: false, error: '主 WAN 接口受保护，不能删除' };
	}
	let ctx = cursor();
	if (ctx.get('network', iface, 'campusnet') != '1') {
		return { ok: false, error: '该接口不是本插件创建的虚拟线路，已拒绝删除（如需取消管理请直接删除配置项）' };
	}
	let dev = ctx.get('network', iface, 'device') || '';
	let pol = globals.mwan3_policy || 'balanced';

	backup_configs();
	try {
		// Non-disruptive tear-down of ONLY the target interface
		exec_cmd('mwan3 ifdown ' + shell_quote(iface));
		exec_cmd('ubus call network.interface.' + shell_quote(iface) + ' down');

		detach_v4_members(ctx, pol, iface);
		detach_v6_companion(ctx, iface);

		remove_from_wan_zone(ctx, iface);
		ctx.delete('network', iface);
		if (dev && ctx.get('network', 'cn_' + dev, 'campusnet') == '1') {
			ctx.delete('network', 'cn_' + dev);
		}

		ctx.commit('network');
		ctx.commit('firewall');
		ctx.commit('mwan3');

		exec_cmd('ubus call network reload');
		exec_cmd('/etc/init.d/firewall reload');
		exec_cmd('/etc/init.d/mwan3 reload');

		let warning = '';
		if (dev && fs.stat('/sys/class/net/' + dev)) {
			warning = '配置已删除，但设备 ' + dev + ' 仍存在，请稍后重试或手动清理';
			log_msg('warn', sprintf('[%s] %s', iface, warning));
		}

		log_msg('info', sprintf('已无感删除虚拟线路 %s (%s)', iface, dev));
		return { ok: true, iface, dev, warning };
	} catch (e) {
		restore_configs();
		reload_runtime();
		log_msg('error', '删除虚拟线路失败并已回滚: ' + to_str(e));
		return { ok: false, error: '删除失败并已回滚: ' + to_str(e) };
	}
}

// One-click import of existing mwan3 WAN interfaces (e.g. vwan2..vwan7) without touching them.
function import_existing_lines(globals) {
	let ctx = cursor();
	let existing = {};
	ctx.foreach('campusnet', 'line', (s) => {
		existing[s.iface || s['.name']] = true;
	});
	let weights = {};
	ctx.foreach('mwan3', 'member', (s) => {
		if (s.interface && s.weight) weights[s.interface] = int(s.weight);
	});
	let imported = [];
	ctx.foreach('mwan3', 'interface', (s) => {
		let iface = s['.name'];
		if (!is_safe_iface(iface) || existing[iface]) return;
		if (s.family == 'ipv6' || match(iface, /(_6$|^wan6$)/)) return;
		let dev = ctx.get('network', iface, 'device') || ctx.get('network', iface, 'ifname') || '';
		if (!dev) return;
		ctx.set('campusnet', iface, 'line');
		ctx.set('campusnet', iface, 'iface', iface);
		ctx.set('campusnet', iface, 'device', dev);
		ctx.set('campusnet', iface, 'enabled', s.enabled == '1' ? '1' : '0');
		ctx.set('campusnet', iface, 'auto_reauth', '1');
		ctx.set('campusnet', iface, 'owner', '');
		ctx.set('campusnet', iface, 'account', '');
		ctx.set('campusnet', iface, 'isp', 'cmcc');
		ctx.set('campusnet', iface, 'terminal', 'desktop');
		ctx.set('campusnet', iface, 'weight', to_str(weights[iface] || 1));
		push(imported, iface);
	});
	if (length(imported) > 0) {
		ctx.commit('campusnet');
		log_msg('info', '已导入现有 MWAN3 线路: ' + join(', ', imported));
	}
	return imported;
}

function list_mwan3_status() {
	let fast = list_mwan3_status_fast();
	if (length(keys(fast)) > 0) return fast;
	let r = exec_cmd('mwan3 interfaces');
	let status = {};
	for (let row in split(r.raw_out, '\n')) {
		let m = match(row, /^[ \t]*interface[ \t]+([A-Za-z0-9_]+)[ \t]+is[ \t]+([a-z]+)/);
		if (m) status[m[1]] = m[2];
	}
	return status;
}

function list_system_ifaces() {
	let ctx = cursor();
	let res = [];
	ctx.foreach('network', 'interface', (s) => {
		let n = s['.name'];
		if (n == 'loopback' || n == 'lan') return;
		push(res, {
			iface: n,
			device: s.device || s.ifname || '',
			proto: s.proto || '',
			managed: s.campusnet == '1',
		});
	});
	return res;
}

export {
	find_default_rule, next_free_slot, gen_mac, line_mac_supported, set_line_mac,
	add_virtual_line, delete_virtual_line, import_existing_lines,
	list_mwan3_status, list_system_ifaces
};
