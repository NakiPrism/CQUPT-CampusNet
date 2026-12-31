#!/bin/sh
# Run on OpenWrt/ImmortalWrt 25.12 router or Linux with apk-tools 3 to build a native APK v3 (ADB).
# Usage: sh tools/pack-v3-on-router.sh [output.apk]
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-"$ROOT/luci-app-campusnet-ax6000-3.0.5-r1-v3.apk"}
APK=${APK:-apk}
NAME=luci-app-campusnet-ax6000
VER=3.0.5-r1
DEPS="luci-base ucode ucode-mod-fs ucode-mod-uci ucode-mod-ubus ucode-mod-rtnl ucode-mod-uloop rpcd curl mwan3 firewall4 nftables kmod-macvlan kmod-ifb kmod-sched-core kmod-sched-cake tc-tiny"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp -a "$ROOT/root/." "$WORK/"
chmod 755 "$WORK/etc/init.d/campusnet" "$WORK/etc/init.d/landrop" "$WORK/etc/hotplug.d/iface/95-campusnet" \
	"$WORK/usr/lib/campusnet/daemon.uc" "$WORK/usr/lib/campusnet/worker.uc" \
	"$WORK/usr/share/landrop/landrop.uc" "$WORK/usr/libexec/rpcd/luci.campusnet"
chmod 600 "$WORK/etc/config/campusnet"

META="$WORK/lib/apk/packages"
mkdir -p "$META"
printf '/etc/config/campusnet\n' > "$META/$NAME.conffiles"
HASH=$(sha256sum "$WORK/etc/config/campusnet" | awk '{print $1}')
printf '/etc/config/campusnet %s\n' "$HASH" > "$META/$NAME.conffiles_static"

"$APK" mkpkg \
	--info "name:$NAME" \
	--info "version:$VER" \
	--info "arch:noarch" \
	--info "description:Native OpenWrt 25.12 CQUPT multi-WAN auth, terminal quota, weighted nftables and CAKE" \
	--info "license:MIT" \
	--info "depends:$DEPS" \
	--files "$WORK" \
	--output "$OUT"

echo "Built native APK v3: $OUT"
