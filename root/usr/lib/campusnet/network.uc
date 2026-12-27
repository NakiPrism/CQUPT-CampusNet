// Dynamic MACVLAN + fw4 zone + mwan3-nft manager v2.1.0.
// - Non-disruptive add/delete (uses targeted ubus/mwan3 ifup/ifdown instead of global mwan3 restart)
// - Defaults to MACVLAN mode `vepa` (avoids campus switch MAC-flap / loop alarms)
// - True random locally-administered MAC with optional custom MAC lock
// - One-click import of existing mwan3/network WAN interfaces
import * as fs from 'fs';
import { cursor } from 'uci';
import {
	to_str, rand_int, discover_base_device, exec_cmd, shell_quote,
	is_safe_iface, is_safe_dev, is_valid_mac, normalize_mac_colon, log_msg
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

function set_line_mac(iface, mac) {
	if (!is_safe_iface(iface) || !is_valid_mac(mac)) return false;
	let norm = normalize_mac_colon(mac);
	let ctx = cursor();
	let dev = ctx.get('network', iface, 'device') || '';
	if (!dev) return false;
	let dev_sec = 'cn_' + dev;
	if (ctx.get('network', dev_sec) == 'device') {
		ctx.set('network', dev_sec, 'macaddr', norm);
		ctx.commit('network');
		exec_cmd('ubus call network reload');
		return true;
	}
	return false;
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

		if (!ensure_wan_zone(ctx, iface)) {
			die('未找到 firewall wan 区域');
		}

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
		ctx.set('mwan3', iface, 'campusnet', '1');

		ctx.set('mwan3', member, 'member');
		ctx.set('mwan3', member, 'interface', iface);
		ctx.set('mwan3', member, 'metric', '1');
		ctx.set('mwan3', member, 'weight', to_str(weight));

		let members = ctx.get('mwan3', pol, 'use_member') || [];
		if (type(members) == 'string') members = split(trim(members), /[ \t]+/);
		if (index(members, member) < 0) push(members, member);
		ctx.set('mwan3', pol, 'use_member', members);

		ctx.commit('network');
		ctx.commit('firewall');
		ctx.commit('mwan3');

		// Bring up new interface and reload mwan3 so mwan3track picks up the new section
		exec_cmd('ubus call network reload');
		exec_cmd('ubus call network.interface.' + shell_quote(iface) + ' up');
		exec_cmd('/etc/init.d/firewall reload');
		exec_cmd('/etc/init.d/mwan3 reload');
		exec_cmd('mwan3 ifup ' + shell_quote(iface));

		log_msg('info', sprintf('已无感添加虚拟线路 %s (%s -> %s, mode=%s, mac=%s)', iface, dev, base_dev, globals.macvlan_mode || 'vepa', mac));
		return { ok: true, iface, dev, base_dev, weight, mac };
	} catch (e) {
		restore_configs();
		exec_cmd('ubus call network reload');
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

		let members_to_del = [];
		ctx.foreach('mwan3', 'member', (s) => {
			if (s.interface == iface) push(members_to_del, s['.name']);
		});
		let pol_members = ctx.get('mwan3', pol, 'use_member') || [];
		if (type(pol_members) == 'string') pol_members = split(trim(pol_members), /[ \t]+/);
		let next_pol = filter(pol_members, (m) => index(members_to_del, m) < 0);
		ctx.set('mwan3', pol, 'use_member', next_pol);
		for (let m in members_to_del) ctx.delete('mwan3', m);

		// Disable mwan3 interface instead of deleting to avoid shifting live slots
		if (ctx.get('mwan3', iface)) {
			ctx.set('mwan3', iface, 'enabled', '0');
		}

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

		log_msg('info', sprintf('已无感删除虚拟线路 %s (%s)', iface, dev));
		return { ok: true, iface, dev };
	} catch (e) {
		restore_configs();
		exec_cmd('ubus call network reload');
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
	find_default_rule, next_free_slot, gen_mac, set_line_mac,
	add_virtual_line, delete_virtual_line, import_existing_lines,
	list_mwan3_status, list_system_ifaces
};
