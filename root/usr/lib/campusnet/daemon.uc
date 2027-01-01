#!/usr/bin/ucode
// Native uloop event-driven, parallel CampusNet AX6000 daemon v3.0.0 (OpenWrt / ImmortalWrt 25.12).
// - Driven by libubox `uloop` timers & signals (zero busy-sleep polling)
// - Zero-fork mwan3track tmpfs monitoring + instant traffic/CAKE sync on online-set changes
// - Runs up to `max_parallel` (default 4) line workers concurrently via worker.uc
import * as fs from 'fs';
import * as uloop from 'uloop';
import {
	VERSION, RUN_DIR, STATE_FILE, PID_FILE, EVENTS_FILE, to_str, self_pid,
	ensure_dir, atomic_write, load_config, parse_json_safe, resolve_iface_runtime,
	read_net_bytes, discover_base_device, list_macvlan_children, shell_quote, log_msg,
	delete_portal_rule, try_lock, release_lock, cleanup_stale_inputs,
	PORTAL_RULE_FILE, PORTAL_LOCK_NAME, portal_selection_expired
} from './common.uc';
import { sync_traffic, reset_all, check_flow_offloading, invalidate_detect_cache } from './traffic.uc';
import { list_mwan3_status } from './network.uc';

const WORKER_BIN = '/usr/lib/campusnet/worker.uc';
const WORKER_DIR = RUN_DIR + '/workers';

let running = true;
let dirty_events = false;
let reload_cfg = false;

let line_states = {};
let rate_samples = {};
let last_mwan_sig = '';
let traffic_state = { phase: 'init', active_lines: 0, offload: check_flow_offloading() };
let cfg = load_config();
let last_full = 0;
let last_rate = 0;
let base_dev_cache = '';
let base_dev_at = 0;

// Cache the physical base device for 60s (or until reload/missing device) so
// the 5-second rate sampler does not open a fresh ubus connection every tick.
function current_base_dev(cur_cfg) {
	let now = time();
	if (!base_dev_cache || (now - base_dev_at) >= 60 || !fs.stat('/sys/class/net/' + base_dev_cache)) {
		base_dev_cache = discover_base_device(cur_cfg.globals);
		base_dev_at = now;
	}
	return base_dev_cache;
}

function mwan_online_sig(mwan) {
	let on = [];
	for (let k in keys(mwan)) {
		if (mwan[k] == 'online') push(on, k);
	}
	return join(',', sort(on));
}

function get_state(iface) {
	if (!line_states[iface]) {
		line_states[iface] = {
			status: 'unknown',
			msg: '等待检测',
			online_uid: '',
			online_terminal: '',
			mismatch: false,
			rtt_ms: 0,
			ip: '',
			dev: '',
			misses: 0,
			dhcp_misses: 0,
			attempts: 0,
			scheduled_at: 0,
			next_retry: 0,
			halted: false,
			last_check: 0,
			last_ok: 0,
			rx_mbps: 0,
			tx_mbps: 0,
			rx_bytes: 0,
			tx_bytes: 0,
			mwan3: 'unknown',
		};
	}
	return line_states[iface];
}

function update_rates(iface, rx, tx, st) {
	let now = time();
	let prev = rate_samples[iface];
	st.rx_bytes = rx || 0;
	st.tx_bytes = tx || 0;
	if (prev && now > prev.ts && st.rx_bytes >= prev.rx && st.tx_bytes >= prev.tx) {
		let dt = now - prev.ts;
		st.rx_mbps = ((st.rx_bytes - prev.rx) * 8.0) / (dt * 1000000.0);
		st.tx_mbps = ((st.tx_bytes - prev.tx) * 8.0) / (dt * 1000000.0);
	}
	rate_samples[iface] = { ts: now, rx: st.rx_bytes, tx: st.tx_bytes };
}

// Subtract MACVLAN child traffic from the parent physical NIC counter (e.g. `wan` on `eth1`)
// so per-line stats reflect true net traffic instead of summing every child line into `wan1`.
function normalize_parent_counters(cur_cfg) {
	let base_dev = current_base_dev(cur_cfg);
	if (!base_dev) return;
	let children = list_macvlan_children(base_dev);
	let parent_iface = null;
	let child_rx = 0;
	let child_tx = 0;
	let child_count = 0;
	for (let line in cur_cfg.lines) {
		let st = line_states[line.iface];
		if (!st || !st.dev) continue;
		if (st.raw_rx_bytes == null) st.raw_rx_bytes = st.rx_bytes || 0;
		if (st.raw_tx_bytes == null) st.raw_tx_bytes = st.tx_bytes || 0;
		if (st.dev == base_dev) {
			parent_iface = line.iface;
		} else if (children[st.dev]) {
			child_rx += st.raw_rx_bytes;
			child_tx += st.raw_tx_bytes;
			child_count++;
		}
	}
	if (parent_iface) {
		let pst = line_states[parent_iface];
		if (child_count > 0) {
			let net_rx = pst.raw_rx_bytes - child_rx;
			let net_tx = pst.raw_tx_bytes - child_tx;
			if (net_rx < 0) net_rx = 0;
			if (net_tx < 0) net_tx = 0;
			pst.total_rx_bytes = pst.raw_rx_bytes;
			pst.total_tx_bytes = pst.raw_tx_bytes;
			update_rates(parent_iface, net_rx, net_tx, pst);
		} else {
			update_rates(parent_iface, pst.raw_rx_bytes, pst.raw_tx_bytes, pst);
		}
	}
}

function save_snapshot() {
	ensure_dir(RUN_DIR, 0o700);
	atomic_write(STATE_FILE, sprintf('%J\n', {
		version: VERSION,
		ts: time(),
		lines: line_states,
		traffic: traffic_state,
	}), 0o600);
}

function drain_events() {
	let draining = EVENTS_FILE + '.draining';
	if (!fs.rename(EVENTS_FILE, draining)) return [];
	let raw = fs.readfile(draining);
	fs.unlink(draining);
	if (!raw) return [];
	let set = {};
	for (let row in split(raw, '\n')) {
		let cols = split(trim(row), /[ \t]+/);
		if (length(cols) >= 3) set[cols[2]] = cols[1];
	}
	return keys(set);
}

// Run a batch of lines concurrently (up to `max_parallel` workers at once)
function run_batch_parallel(cur_cfg, batch) {
	ensure_dir(WORKER_DIR, 0o700);
	let base_dev = current_base_dev(cur_cfg);
	let handles = [];
	for (let line in batch) {
		let iface = line.iface;
		let st = get_state(iface);
		let in_f = WORKER_DIR + '/' + iface + '.in';
		let out_f = WORKER_DIR + '/' + iface + '.out';
		fs.unlink(out_f);
		fs.writefile(in_f, sprintf('%J\n', st));
		fs.chmod(in_f, 0o600);
		let cmd = sprintf('/usr/bin/ucode %s %s %s %s 2>/dev/null',
			shell_quote(WORKER_BIN), shell_quote(iface), shell_quote(in_f), shell_quote(out_f));
		let p = fs.popen(cmd, 'r');
		push(handles, { iface, pipe: p, in_f, out_f });
	}
	for (let h in handles) {
		if (h.pipe) {
			h.pipe.read('all');
			h.pipe.close();
		}
		let updated = parse_json_safe(fs.readfile(h.out_f) || '');
		fs.unlink(h.in_f);
		fs.unlink(h.out_f);
		if (updated) {
			let st = get_state(h.iface);
			for (let k in keys(updated)) st[k] = updated[k];
			st.raw_rx_bytes = st.rx_bytes || 0;
			st.raw_tx_bytes = st.tx_bytes || 0;
			if (!base_dev || st.dev != base_dev) {
				update_rates(h.iface, st.rx_bytes, st.tx_bytes, st);
			}
		}
	}
}

function apply_traffic_sync(cur_cfg, ok_msg, err_prefix, mwan) {
	try {
		traffic_state = sync_traffic(cur_cfg);
		if (mwan != null) last_mwan_sig = mwan_online_sig(mwan);
		if (ok_msg != null) log_msg('info', ok_msg);
	} catch (e) {
		traffic_state = { phase: 'error', error: to_str(e), offload: check_flow_offloading() };
		log_msg('error', err_prefix + to_str(e));
	}
}

function run_cycle(cur_cfg, target_ifaces) {
	cleanup_stale_inputs();
	let mwan = list_mwan3_status();
	// A changed online set means mwan3 state moved: re-probe tables / qdiscs.
	if (mwan_online_sig(mwan) != last_mwan_sig) invalidate_detect_cache();
	let queue = [];
	for (let line in cur_cfg.lines) {
		let st = get_state(line.iface);
		st.mwan3 = mwan[line.iface] || 'unknown';
		if (target_ifaces && index(target_ifaces, line.iface) < 0) continue;
		if (!cur_cfg.globals.enabled) continue;
		push(queue, line);
	}

	let cap = cur_cfg.globals.max_parallel || 4;
	if (cap < 1) cap = 1;
	if (cap > 8) cap = 8;

	for (let i = 0; i < length(queue); i += cap) {
		if (!running) break;
		run_batch_parallel(cur_cfg, slice(queue, i, i + cap));
		normalize_parent_counters(cur_cfg);
		save_snapshot();
	}

	apply_traffic_sync(cur_cfg, null, '流控同步异常: ', mwan);
	save_snapshot();
}

function run_scheduled(cur_cfg) {
	let now = time();
	let due = [];
	for (let line in cur_cfg.lines) {
		let st = line_states[line.iface];
		if (st && st.scheduled_at > 0 && st.scheduled_at <= now) {
			push(due, line.iface);
		}
	}
	if (length(due) > 0) {
		run_cycle(cur_cfg, due);
		// A scheduled batch already synced traffic; do not let the next tick start
		// a second full cycle right behind it.
		last_full = time();
	}
}

function sample_rates_only(cur_cfg) {
	let changed = false;
	let base_dev = current_base_dev(cur_cfg);
	let mwan = list_mwan3_status();
	let sig = mwan_online_sig(mwan);
	for (let line in cur_cfg.lines) {
		let st = get_state(line.iface);
		let next_mw = mwan[line.iface] || 'unknown';
		if (st.mwan3 != next_mw) {
			st.mwan3 = next_mw;
			changed = true;
		}
		let dev = st.dev || line.device || '';
		let rx = 0;
		let tx = 0;
		if (dev && fs.stat('/sys/class/net/' + dev)) {
			let stats = read_net_bytes(dev);
			rx = stats.rx;
			tx = stats.tx;
			if (!st.dev) st.dev = dev;
		} else {
			let rt = resolve_iface_runtime(line.iface, line.device);
			dev = rt.dev || '';
			if (dev) {
				st.dev = dev;
				rx = rt.rx_bytes || 0;
				tx = rt.tx_bytes || 0;
			}
		}
		if (dev) {
			st.raw_rx_bytes = rx;
			st.raw_tx_bytes = tx;
			if (!base_dev || dev != base_dev) {
				update_rates(line.iface, rx, tx, st);
			}
			changed = true;
		}
	}
	if (changed) normalize_parent_counters(cur_cfg);
	if (sig != last_mwan_sig) {
		last_mwan_sig = sig;
		invalidate_detect_cache();
		apply_traffic_sync(cur_cfg,
			sprintf('检测到 mwan3 在线线路变化 (%s)，已即时同步流控', sig || 'none'),
			'即时流控同步异常: ');
		changed = true;
	}
	if (changed) save_snapshot();
}

function cleanup_expired_portal_rule() {
	let raw = fs.readfile(PORTAL_RULE_FILE);
	if (!raw) return;
	let s = parse_json_safe(raw);
	if (!portal_selection_expired(s)) return;
	// Serialize with rpcd select_portal()/clear_portal() and re-read the file
	// under the shared lock, so a freshly written selection is never removed.
	let lk = try_lock(PORTAL_LOCK_NAME);
	if (!lk) return;
	try {
		raw = fs.readfile(PORTAL_RULE_FILE);
		s = raw ? parse_json_safe(raw) : null;
		if (portal_selection_expired(s)) {
			if (delete_portal_rule()) {
				fs.unlink(PORTAL_RULE_FILE);
			} else {
				log_msg('warn', '删除过期门户选路规则失败，保留 portal_select.json 以便重试');
			}
		}
	} catch (e) {
		log_msg('warn', '清理过期门户选路规则异常: ' + to_str(e));
	}
	release_lock(lk);
}

function prune_state_for_config(cur_cfg) {
	// Drop per-line state for lines that no longer exist, so state.json and
	// rate samples do not keep ghosts of deleted virtual lines.
	let known = {};
	for (let l in cur_cfg.lines) known[l.iface] = true;
	let next_states = {};
	let next_samples = {};
	for (let k in keys(line_states)) {
		if (!known[k]) continue;
		line_states[k].halted = false;
		line_states[k].next_retry = 0;
		line_states[k].scheduled_at = 0;
		next_states[k] = line_states[k];
		if (rate_samples[k]) next_samples[k] = rate_samples[k];
	}
	line_states = next_states;
	rate_samples = next_samples;
}

function tick() {
	if (!running) return;
	cleanup_expired_portal_rule();
	let now = time();
	if (reload_cfg) {
		reload_cfg = false;
		cfg = load_config();
		invalidate_detect_cache();
		base_dev_cache = '';
		base_dev_at = 0;
		prune_state_for_config(cfg);
		log_msg('info', '已重载配置');
	}

	if (dirty_events) {
		dirty_events = false;
		let changed = drain_events();
		run_cycle(cfg, length(changed) > 0 ? changed : null);
		last_full = time();
		last_rate = last_full;
	} else if (now - last_full >= (cfg.globals.check_interval || 60)) {
		run_cycle(cfg, null);
		last_full = time();
		last_rate = last_full;
	} else {
		run_scheduled(cfg);
		if (now - last_rate >= 5) {
			sample_rates_only(cfg);
			last_rate = time();
		}
	}
}

let tick_timer = null;
function schedule_tick(delay_ms) {
	if (!running) return;
	tick_timer = uloop.timer(delay_ms, () => {
		if (!running) return;
		tick();
		schedule_tick(1000);
	});
}

ensure_dir(RUN_DIR, 0o700);
ensure_dir(WORKER_DIR, 0o700);
fs.writefile(PID_FILE, sprintf('%d\n', self_pid()));
log_msg('info', 'campusnet-ax6000 v' + VERSION + ' uloop 事件驱动守护进程已启动');

uloop.init();

uloop.signal('SIGTERM', () => {
	running = false;
	uloop.end();
});
uloop.signal('SIGINT', () => {
	running = false;
	uloop.end();
});
uloop.signal('SIGHUP', () => {
	reload_cfg = true;
	dirty_events = true;
	if (tick_timer) tick_timer.set(50);
});
uloop.signal('SIGUSR1', () => {
	dirty_events = true;
	if (tick_timer) tick_timer.set(50);
});

schedule_tick(100);
uloop.run();

try { reset_all(cfg.globals); } catch (e) {}
fs.unlink(PID_FILE);
log_msg('info', 'campusnet-ax6000 守护进程已安全停止');
