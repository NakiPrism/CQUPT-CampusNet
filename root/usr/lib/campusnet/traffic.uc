// Modern nftables + CAKE traffic manager v3.0.0 for OpenWrt/ImmortalWrt 25.12.
//   - Zero-fork Netlink (`rtnl`) + tmpfs (`mwan3track`) online member discovery
//   - Seamless support for both `mwan3-nft` (native inet mwan3 TCP+UDP+IPv6) and `weighted_rr`
//   - Per-line configurable DOWNLOAD (IFB cnqX) and UPLOAD (egress dev) CAKE queues with tunable RTT (default 30ms)
//   - Automatic parent physical NIC upload bandwidth scaling across active MACVLAN lines (up to 2400mbit)
import * as fs from 'fs';
import { cursor } from 'uci';
import {
	to_str, exec_cmd, shell_quote, parse_json_safe, is_safe_dev,
	rtnl_ipv4_rules, list_mwan3_status_fast, read_mwan3track_info,
	resolve_iface_runtime, discover_base_device, ensure_dir, log_msg
} from './common.uc';

const TABLE = 'campusnet';
const IFB_PREFIX = 'cnq';
const IFB_STATE = '/var/run/campusnet/ifb';
const NFT_SIG_FILE = '/var/run/campusnet/nft.sig';
let last_sync_log = '';
let last_dyn_sig = '';
let last_dyn_apply = 0;

function check_flow_offloading() {
	let ctx = cursor();
	let sw = ctx.get('firewall', '@defaults[0]', 'flow_offloading') == '1';
	let hw = ctx.get('firewall', '@defaults[0]', 'flow_offloading_hw') == '1';
	return { software: sw, hardware: hw, active: sw || hw };
}

// Auto-detect which nftables table mwan3 uses: `inet mwan3` (mwan3-nft) or `ip mangle` (iptables-nft).
function detect_mwan3_table() {
	if (exec_cmd('nft list table inet mwan3').rc == 0) return { family: 'inet', table: 'mwan3', label: 'inet mwan3 (mwan3-nft)' };
	if (exec_cmd('nft list chain ip mangle mwan3_rules').rc == 0 || exec_cmd('nft list chain ip mangle mwan3_hook').rc == 0)
		return { family: 'ip', table: 'mangle', label: 'ip mangle (mwan3 iptables-nft)' };
	return null;
}

function extract_mark_recursive(node) {
	if (type(node) == 'number') {
		if (node > 0 && node < 0x3d00 && (node % 256) == 0) return node;
		return 0;
	}
	if (type(node) == 'array') {
		for (let item in node) {
			let v = extract_mark_recursive(item);
			if (v > 0) return v;
		}
	} else if (type(node) == 'object') {
		for (let k in keys(node)) {
			let v = extract_mark_recursive(node[k]);
			if (v > 0) return v;
		}
	}
	return 0;
}

function parse_mwan3_policy_text(policy_text, line_weights) {
	let result = [];
	let seen = {};
	for (let row in split(to_str(policy_text), '\n')) {
		let s = trim(row);
		let cm = match(s, /comment[ \t]+"([A-Za-z0-9_]+)[ \t]+([0-9]+)[ \t]+([0-9]+)"/);
		if (!cm) continue;
		let iface = cm[1];
		let mm = match(s, /0x0*([1-9a-fA-F][0-9a-fA-F]*00)/);
		if (!mm) continue;
		let mark_val = hex(mm[1]);
		let weight = (line_weights && line_weights[iface]) ? int(line_weights[iface]) : int(cm[2] || 1);
		if (weight < 1) weight = 1;
		if (mark_val > 0 && mark_val < 0x3d00 && (mark_val % 256) == 0 && !seen[iface]) {
			seen[iface] = true;
			push(result, { iface, mark: sprintf('0x%x', mark_val), weight });
		}
	}
	return result;
}

function parse_mwan3_policy_json(policy_json, line_weights) {
	let data = type(policy_json) == 'string' ? parse_json_safe(policy_json) : policy_json;
	if (!data || type(data.nftables) != 'array') return [];
	let result = [];
	let seen = {};
	for (let entry in data.nftables) {
		let rule = entry.rule;
		if (!rule || type(rule.expr) != 'array') continue;
		let comment = rule.comment || '';
		let cm = match(comment, /^([A-Za-z0-9_]+)[ \t]+([0-9]+)[ \t]+([0-9]+)$/);
		if (!cm) continue;
		let iface = cm[1];
		let weight = (line_weights && line_weights[iface]) ? int(line_weights[iface]) : int(cm[2] || 1);
		if (weight < 1) weight = 1;
		let mark_val = 0;
		for (let ex in rule.expr) {
			if (ex.mangle && ex.mangle.value != null) {
				mark_val = extract_mark_recursive(ex.mangle.value);
				if (mark_val > 0) break;
			}
		}
		if (mark_val > 0 && mark_val < 0x3d00 && (mark_val % 256) == 0 && !seen[iface]) {
			seen[iface] = true;
			push(result, { iface, mark: sprintf('0x%x', mark_val), weight });
		}
	}
	return result;
}

// Build atomic weighted nftables ruleset for non-destructive 0x3f00 mark assignment.
function build_weighted_nft(members) {
	if (!members || length(members) == 0) return '';
	let out = [ `table inet ${TABLE} {` ];
	let slots = [];
	for (let i = 0; i < length(members); i++) {
		let m = members[i];
		out = [ ...out,
			`    chain set_mark_${i} {`,
			`        counter meta mark set meta mark | ${m.mark}`,
			`        ct mark set ct mark | ${m.mark}`,
			'    }'
		];
		let w = m.weight || 1;
		if (w > 20) w = 20;
		for (let k = 0; k < w; k++) push(slots, i);
	}
	push(out, '    chain prerouting {');
	push(out, '        type filter hook prerouting priority -155; policy accept;');
	let guard = 'iifname "br-lan" ip protocol tcp tcp flags & (fin|syn|rst|ack) == syn meta mark & 0x3f00 == 0x0 ct mark & 0x3f00 == 0x0';
	if (length(members) == 1) {
		push(out, `        ${guard} goto set_mark_0`);
	} else {
		let entries = [];
		for (let idx = 0; idx < length(slots); idx++) {
			push(entries, `${idx} : goto set_mark_${slots[idx]}`);
		}
		push(out, `        ${guard} numgen inc mod ${length(slots)} vmap { ${join(', ', entries)} }`);
	}
	push(out, '    }');
	push(out, '}');
	return join('\n', out) + '\n';
}

function nft_table_exists() {
	let r = exec_cmd('nft list tables inet');
	return !!match(r.raw_out, regexp('(^|\\n)table inet ' + TABLE + '(\\n|$)'));
}

function clear_nft() {
	fs.unlink(NFT_SIG_FILE);
	if (nft_table_exists()) {
		exec_cmd('nft delete table inet ' + TABLE);
	}
}

function apply_nft_balance(members) {
	if (length(members) == 0) {
		clear_nft();
		return;
	}
	let desired = build_weighted_nft(members);
	let exists = nft_table_exists();
	// Idempotent zero-churn sync: skip flushing inet campusnet when ruleset is unchanged
	if (exists && fs.readfile(NFT_SIG_FILE) == desired) {
		return;
	}
	let batch = (exists ? `flush table inet ${TABLE}\n` : '') + desired;
	let r = exec_cmd('nft -f -', batch);
	if (r.rc != 0) die('nft 下发失败');
	fs.writefile(NFT_SIG_FILE, desired);
}

function remove_slot(idx) {
	let ifb = IFB_PREFIX + to_str(idx);
	let base_dev_file = IFB_STATE + '/' + to_str(idx) + '.base';
	let up_dev_file = IFB_STATE + '/' + to_str(idx) + '.updev';
	let iface_file = IFB_STATE + '/' + to_str(idx) + '.iface';
	let base_dev = trim(fs.readfile(base_dev_file) || '');
	let up_dev = trim(fs.readfile(up_dev_file) || '');

	if (base_dev && is_safe_dev(base_dev)) {
		exec_cmd(`tc filter del dev ${shell_quote(base_dev)} parent ffff: protocol ip pref ${32000 + idx}`);
	}
	if (fs.stat('/sys/class/net/' + ifb)) {
		exec_cmd('ip link del ' + shell_quote(ifb));
	}
	if (up_dev && is_safe_dev(up_dev) && fs.stat('/sys/class/net/' + up_dev)) {
		exec_cmd(`tc qdisc del dev ${shell_quote(up_dev)} root`);
	}
	fs.unlink(IFB_STATE + '/' + to_str(idx));
	fs.unlink(base_dev_file);
	fs.unlink(up_dev_file);
	fs.unlink(iface_file);
}

function reset_cake(base_dev) {
	ensure_dir(IFB_STATE, 0o700);
	for (let i = 0; i < 20; i++) {
		remove_slot(i);
	}
	if (base_dev && is_safe_dev(base_dev)) {
		let filters = exec_cmd(`tc filter show dev ${shell_quote(base_dev)} parent ffff:`).out;
		if (!filters) {
			exec_cmd(`tc qdisc del dev ${shell_quote(base_dev)} ingress`);
		}
	}
}

function reset_all(globals) {
	clear_nft();
	let base_dev = discover_base_device(globals);
	reset_cake(base_dev);
}

function apply_cake_for_line(idx, iface, base_dev, dev, ip, down_mbit, up_mbit, diffserv, rtt) {
	let ds = diffserv || 'diffserv4';
	let target_rtt = index(['30ms', '50ms', '100ms'], rtt) >= 0 ? rtt : '30ms';
	let ifb = IFB_PREFIX + to_str(idx);
	let sig = sprintf('%s|%s|%s|%d|%d|%s|%s', iface, dev, ip, down_mbit, up_mbit, ds, target_rtt);
	let tag_file = IFB_STATE + '/' + to_str(idx);
	let cur_sig = trim(fs.readfile(tag_file) || '');

	if (cur_sig == sig && (down_mbit <= 0 || fs.stat('/sys/class/net/' + ifb))) {
		// The signature files alone cannot prove the kernel queues survived (manual tc
		// flush, interface recreation, ...). Verify the actual qdiscs before skipping.
		let q_ok = true;
		if (down_mbit > 0) {
			let q = exec_cmd('tc qdisc show dev ' + shell_quote(ifb));
			if (q.rc != 0 || !match(q.out, /qdisc cake /)) q_ok = false;
		}
		if (q_ok && up_mbit > 0 && is_safe_dev(dev)) {
			let q = exec_cmd('tc qdisc show dev ' + shell_quote(dev));
			if (q.rc != 0 || !match(q.out, /qdisc cake /)) q_ok = false;
		}
		if (q_ok) return;
	}
	remove_slot(idx);

	// Download CAKE: `ingress` + `ethernet` + `diffserv4` + tight `rtt 30ms` keeps P95 latency crisp under load
	if (down_mbit > 0 && is_safe_dev(base_dev)) {
		exec_cmd('ip link add ' + shell_quote(ifb) + ' type ifb');
		exec_cmd('ip link set ' + shell_quote(ifb) + ' up');
		exec_cmd(`tc qdisc replace dev ${shell_quote(ifb)} root handle 1: cake bandwidth ${down_mbit}mbit ${ds} nat dual-dsthost ingress ethernet rtt ${target_rtt}`);
		exec_cmd(`tc filter add dev ${shell_quote(base_dev)} parent ffff: protocol ip pref ${32000 + idx} u32 match ip dst ${ip}/32 action mirred egress redirect dev ${shell_quote(ifb)}`);
		fs.writefile(IFB_STATE + '/' + to_str(idx) + '.base', base_dev);
	}

	// Upload CAKE: `ack-filter` thins redundant TCP ACKs on busy multi-WAN downloads
	if (up_mbit > 0 && is_safe_dev(dev)) {
		exec_cmd(`tc qdisc replace dev ${shell_quote(dev)} root handle 1: cake bandwidth ${up_mbit}mbit ${ds} nat dual-srchost ack-filter ethernet rtt ${target_rtt}`);
		fs.writefile(IFB_STATE + '/' + to_str(idx) + '.updev', dev);
	}
	fs.writefile(IFB_STATE + '/' + to_str(idx) + '.iface', iface);
	fs.writefile(tag_file, sig);
}

// Zero-fork online member + fwmark discovery using tmpfs mwan3track + Netlink RTM_GETRULE,
// with graceful CLI fallback (`mwan3 interfaces` + `ip -4 rule`).
function discover_online_members(cfg) {
	let fast = list_mwan3_status_fast();
	let online = {};
	for (let k in keys(fast)) {
		if (fast[k] == 'online') online[k] = true;
	}
	if (length(keys(online)) == 0) {
		let mwan_out = exec_cmd('mwan3 interfaces').raw_out;
		for (let row in split(to_str(mwan_out), '\n')) {
			let m = match(row, /^[ \t]*interface[ \t]+([A-Za-z0-9_]+)[ \t]+is[ \t]+online([ \t]|$)/);
			if (m) online[m[1]] = true;
		}
	}

	let netlink = rtnl_ipv4_rules();
	let dev_to_table = netlink.dev_to_table;
	let table_to_mark = netlink.table_to_mark;
	if (length(keys(dev_to_table)) == 0 || length(keys(table_to_mark)) == 0) {
		let rules_out = exec_cmd('ip -4 rule').raw_out;
		for (let row in split(to_str(rules_out), '\n')) {
			let md = match(row, /iif[ \t]+([A-Za-z0-9_.-]+)[ \t]+lookup[ \t]+([1-9][0-9]*)/);
			if (md && !dev_to_table[md[1]]) dev_to_table[md[1]] = md[2];
			let mm = match(row, /fwmark[ \t]+(0x[0-9a-fA-F]+)\/0x3[fF]00[ \t]+lookup[ \t]+([1-9][0-9]*)/);
			if (mm && !table_to_mark[mm[2]]) table_to_mark[mm[2]] = lc(mm[1]);
		}
	}

	let result = [];
	let seen = {};
	for (let l in cfg.lines) {
		if (!online[l.iface] || seen[l.iface]) continue;
		let rt = resolve_iface_runtime(l.iface, l.device);
		if (!rt.dev || !rt.ip) continue;
		let tbl = dev_to_table[rt.dev];
		let mark = tbl ? table_to_mark[tbl] : null;
		if (!mark) continue;
		let mv = hex(replace(mark, /^0x/, ''));
		if (mv <= 0 || mv >= 0x3d00 || (mv % 256) != 0) continue;
		seen[l.iface] = true;
		push(result, {
			iface: l.iface,
			dev: rt.dev,
			ip: rt.ip,
			mark: sprintf('0x%x', mv),
			weight: (l.weight && l.weight > 0) ? l.weight : 1,
		});
	}
	return result;
}

// Only log when the effective flow-control state actually changes (was every sync tick,
// which flooded the 450-line RAM log with a debug line per minute and evicted real events).
function note_sync_log(key, msg) {
	if (key == last_sync_log) return;
	last_sync_log = key;
	log_msg('info', msg);
}

function compute_dynamic_weight(base_weight, latency_ms, loss_pct) {
	let base = int(base_weight || 1);
	if (base < 1) base = 1;
	let lat = int(latency_ms || 0);
	let loss = int(loss_pct || 0);
	let factor = 4;
	if (loss >= 20 || lat >= 300) {
		factor = 1;
	} else if (loss >= 5 || lat >= 150) {
		factor = 2;
	} else if (loss >= 1 || lat >= 80) {
		factor = 3;
	}
	let w = base * factor;
	if (w < 1) w = 1;
	if (w > 20) w = 20;
	return w;
}

function apply_dynamic_weights(members, globals, line_states) {
	let summary = {};
	if (!globals.dynamic_weight || length(members) == 0) return summary;

	let sig_parts = [];
	let all_same_factor = true;
	let first_w = 0;
	for (let i = 0; i < length(members); i++) {
		let m = members[i];
		let trk = read_mwan3track_info(m.iface);
		let st = line_states ? line_states[m.iface] : null;
		let lat = trk.latency_ms > 0 ? trk.latency_ms : (st ? int(st.rtt_ms || 0) : 0);
		let loss = trk.loss_pct || 0;
		let eff = compute_dynamic_weight(m.weight, lat, loss);
		m.weight = eff;
		m.latency_ms = lat;
		m.loss_pct = loss;
		summary[m.iface] = { weight: eff, latency_ms: lat, loss_pct: loss };
		push(sig_parts, sprintf('%s=%d', m.iface, eff));
		if (i == 0) first_w = eff;
		else if (eff != first_w) all_same_factor = false;
	}

	let sig = join(',', sort(sig_parts));
	let now = time();
	let cooldown = int(globals.dynamic_weight_cooldown || 180);
	if (cooldown < 30) cooldown = 30;

	if (globals.balance_mode == 'mwan3_native' && sig != last_dyn_sig && (last_dyn_apply == 0 || (now - last_dyn_apply) >= cooldown)) {
		let ctx = cursor();
		let changed = false;
		let target_map = {};
		for (let m in members) target_map[m.iface] = m.weight;
		ctx.foreach('mwan3', 'member', (s) => {
			if (s.interface && target_map[s.interface] != null) {
				let want = to_str(target_map[s.interface]);
				if (to_str(s.weight) != want) {
					ctx.set('mwan3', s['.name'], 'weight', want);
					changed = true;
				}
			}
		});
		if (changed) {
			ctx.commit('mwan3');
			exec_cmd('/etc/init.d/mwan3 reload');
			log_msg('info', sprintf('动态权重已同步至 mwan3: %s', sig));
		}
		last_dyn_sig = sig;
		last_dyn_apply = now;
	} else if (globals.balance_mode == 'weighted_rr' && sig != last_dyn_sig) {
		last_dyn_sig = sig;
		last_dyn_apply = now;
		log_msg('info', sprintf('动态权重已更新 (weighted_rr): %s%s', sig, all_same_factor ? ' (均衡)' : ''));
	}
	return summary;
}

function sync_traffic(cfg, line_states) {
	let globals = cfg.globals;
	let base_dev = discover_base_device(globals);
	let offload = check_flow_offloading();

	if (!globals.traffic_enabled) {
		reset_all(globals);
		note_sync_log('off', '流控已关闭 (traffic_enabled=0)');
		return { phase: 'off', active_lines: 0, offload };
	}

	let weights = {};
	let by_iface = {};
	for (let l in cfg.lines) {
		weights[l.iface] = l.weight || 1;
		by_iface[l.iface] = l;
	}

	let mw_tbl = detect_mwan3_table();
	if (!mw_tbl) {
		reset_all(globals);
		note_sync_log('waiting', '流控等待: 未检测到 mwan3 nftables 表');
		return { phase: 'waiting', active_lines: 0, offload };
	}

	// 1. Try universal `mwan3 interfaces` + `ip -4 rule` discovery (works on both ip mangle & inet mwan3)
	let members = discover_online_members(cfg);

	// 2. Fallback to `nft -j` on `inet mwan3` if needed
	if (length(members) == 0 && mw_tbl.family == 'inet') {
		let pol = globals.mwan3_policy || 'balanced';
		let chain_name = 'mwan3_policy_' + pol;
		let pr = exec_cmd(`nft -j list chain ${mw_tbl.family} ${mw_tbl.table} ${shell_quote(chain_name)}`);
		members = pr.rc == 0 ? parse_mwan3_policy_json(pr.raw_out, weights) : [];
		if (length(members) == 0) {
			let pt = exec_cmd(`nft list chain ${mw_tbl.family} ${mw_tbl.table} ${shell_quote(chain_name)}`);
			if (pt.rc == 0) members = parse_mwan3_policy_text(pt.raw_out, weights);
		}
	}

	if (length(members) == 0) {
		reset_all(globals);
		note_sync_log('waiting', '流控等待: 未发现在线 mwan3 线路');
		return { phase: 'waiting', active_lines: 0, offload };
	}

	let dyn_weights = apply_dynamic_weights(members, globals, line_states);

	if (globals.balance_mode == 'weighted_rr') {
		apply_nft_balance(members);
	} else {
		clear_nft();
	}

	ensure_dir(IFB_STATE, 0o700);
	let active_idx = {};
	if (globals.cake_enabled) {
		if (is_safe_dev(base_dev)) {
			let qd = exec_cmd(`tc qdisc show dev ${shell_quote(base_dev)}`).out;
			if (!match(qd, /qdisc ingress/)) {
				exec_cmd(`tc qdisc add dev ${shell_quote(base_dev)} ingress`);
			}
		}
		let total_up = 0;
		for (let m in members) {
			let ml = by_iface[m.iface];
			let u = ml ? ml.up_mbit : globals.default_up_mbit;
			if (u > 0) total_up += u;
		}
		if (total_up > 2400) total_up = 2400;

		for (let i = 0; i < length(members); i++) {
			let m = members[i];
			let l = by_iface[m.iface];
			let rt = resolve_iface_runtime(m.iface, l?.device);
			if (!rt.dev || !rt.ip) continue;
			let down = l ? l.down_mbit : globals.default_down_mbit;
			let up = l ? l.up_mbit : globals.default_up_mbit;
			// Parent physical NIC carries egress of all MACVLAN children too; never cap it to a single line!
			let eff_up = (rt.dev == base_dev && length(members) > 1 && total_up > up) ? total_up : up;
			apply_cake_for_line(i, m.iface, base_dev, rt.dev, rt.ip, down, eff_up, globals.cake_diffserv, globals.cake_rtt);
			active_idx[to_str(i)] = true;
		}
		for (let i = 0; i < 20; i++) {
			if (!active_idx[to_str(i)]) remove_slot(i);
		}
	} else {
		reset_cake(base_dev);
	}

	note_sync_log(
		sprintf('active|%d|%s|%s', length(members), globals.balance_mode, globals.cake_enabled ? 'on' : 'off'),
		sprintf('流控已同步: %d 条在线线路, mode=%s, cake=%s', length(members), globals.balance_mode, globals.cake_enabled ? 'on' : 'off')
	);
	return { phase: 'active', active_lines: length(members), mode: globals.balance_mode, cake: globals.cake_enabled, dynamic_weight: !!globals.dynamic_weight, weights: dyn_weights, offload };
}

// Returns { by_dev: { dev -> stats }, down_by_iface: { iface -> stats } }
function get_cake_stats() {
	let r = exec_cmd('tc -j -s qdisc show');
	let by_dev = {};
	if (r.rc == 0) {
		let arr = parse_json_safe(r.raw_out);
		if (type(arr) == 'array') {
			for (let q in arr) {
				if (q.kind == 'cake' && q.dev) {
					by_dev[q.dev] = {
						bytes: q.bytes || 0,
						drops: q.drops || 0,
						overlimits: q.overlimits || 0,
						backlog: q.backlog || 0,
						bandwidth: q.options?.bandwidth || 0,
					};
				}
			}
		}
	}
	let down_by_iface = {};
	for (let i = 0; i < 20; i++) {
		let iface = trim(fs.readfile(IFB_STATE + '/' + to_str(i) + '.iface') || '');
		let ifb = IFB_PREFIX + to_str(i);
		if (iface && by_dev[ifb]) {
			down_by_iface[iface] = by_dev[ifb];
		}
	}
	return { by_dev, down_by_iface };
}

export {
	detect_mwan3_table, check_flow_offloading, parse_mwan3_policy_json, parse_mwan3_policy_text,
	compute_dynamic_weight, apply_dynamic_weights,
	build_weighted_nft, clear_nft, reset_cake, reset_all, sync_traffic, get_cake_stats
};
