// Pure parameter validation helpers shared by the rpcd backend (no side effects).
import { to_str, is_valid_ipv4, is_safe_iface, is_safe_dev } from './common.uc';

// NaN-safe integer range check (ucode int() returns NaN for non-numeric input).
function valid_int(v, lo, hi) {
	let n = int(v);
	return n == n && n >= lo && n <= hi;
}

// Validate save_global arguments in the same order the RPC always used.
function validate_global_args(args) {
	let ranges = [
		[ 'portal_port', 1, 65535, '门户端口' ],
		[ 'logout_port', 1, 65535, '注销端口' ],
		[ 'default_down_mbit', 1, 10000, '默认下行带宽' ],
		[ 'default_up_mbit', 1, 10000, '默认上行带宽' ],
		[ 'check_interval', 10, 3600, '巡检周期' ],
		[ 'max_parallel', 1, 8, '并发探测线程数' ],
		[ 'jitter_max', 0, 120, '错峰抖动上限' ],
		[ 'fail_threshold', 1, 10, '掉线确认阈值' ],
		[ 'max_backoff', 15, 3600, '最大退避时间' ],
	];
	for (let r in ranges) {
		let v = args[r[0]];
		if (v != null) {
			if (!valid_int(v, r[1], r[2])) {
				return sprintf('%s需为 %d–%d 之间的整数', r[3], r[1], r[2]);
			}
		}
	}
	let enums = [
		[ 'auth_protocol', [ 'portal_xor', 'acsetting_post', 'portal_plain' ], '认证协议' ],
		[ 'macvlan_mode', [ 'vepa', 'private', 'bridge' ], 'MACVLAN 模式' ],
		[ 'balance_mode', [ 'weighted_rr', 'mwan3_native' ], '均衡模式' ],
		[ 'cake_diffserv', [ 'diffserv4', 'besteffort', 'diffserv3' ], 'CAKE 优先级调度模式' ],
		[ 'cake_rtt', [ '30ms', '50ms', '100ms' ], 'CAKE 目标 RTT' ],
	];
	for (let e in enums) {
		let v = args[e[0]];
		if (v != null && index(e[1], v) < 0) return e[2] + '参数无效';
	}
	if (args.portal != null && !is_valid_ipv4(args.portal)) return '认证门户 IP 无效';
	if (args.self_service_url != null && !match(trim(to_str(args.self_service_url)), /^https?:\/\//))
		return '自服务系统地址需以 http:// 或 https:// 开头';
	if (args.base_iface != null && !is_safe_iface(args.base_iface)) return '主 WAN 逻辑接口名无效';
	if (args.base_device != null && trim(to_str(args.base_device)) != '' && !is_safe_dev(trim(to_str(args.base_device))))
		return '主物理 WAN 设备名无效';
	return '';
}

// Per-line numeric options shared by save_line and line_add.
function validate_line_metrics(args) {
	if (args.weight != null && !valid_int(args.weight, 1, 100)) return 'MWAN3 权重需为 1–100 之间的整数';
	if (args.down_mbit != null && !valid_int(args.down_mbit, 0, 10000)) return '下行 CAKE 带宽需为 0–10000 之间的整数（0 表示跟随全局默认）';
	if (args.up_mbit != null && !valid_int(args.up_mbit, 0, 10000)) return '上行 CAKE 带宽需为 0–10000 之间的整数（0 表示跟随全局默认）';
	return '';
}

export { valid_int, validate_global_args, validate_line_metrics };
