#!/bin/sh
# Run on OpenWrt/ImmortalWrt 25.12 router or Linux with apk-tools 3 to build a native APK v3 (ADB).
# Usage: sh tools/pack-v3-on-router.sh [output.apk]
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
APK=${APK:-apk}
NAME=luci-app-campusnet-ax6000
VER=$(awk -F':=' '/^PKG_VERSION:=/{v=$2} /^PKG_RELEASE:=/{r=$2} END{print v "-r" r}' "$ROOT/Makefile")
OUT=${1:-"$ROOT/luci-app-campusnet-ax6000-${VER}-v3.apk"}
DEPS="luci-base ucode ucode-mod-fs ucode-mod-uci ucode-mod-ubus ucode-mod-rtnl ucode-mod-uloop rpcd curl mwan3 firewall4 nftables kmod-macvlan kmod-ifb kmod-sched-core kmod-sched-cake tc-tiny"

WORK=$(mktemp -d)
SCRIPTS=$(mktemp -d)
trap 'rm -rf "$WORK" "$SCRIPTS"' EXIT
cp -a "$ROOT/root/." "$WORK/"
chmod 755 "$WORK/etc/init.d/campusnet" "$WORK/etc/init.d/landrop" "$WORK/etc/hotplug.d/iface/95-campusnet" \
	"$WORK/usr/lib/campusnet/daemon.uc" "$WORK/usr/lib/campusnet/worker.uc" "$WORK/usr/lib/campusnet/portal_cleanup.uc" \
	"$WORK/usr/share/landrop/landrop.uc" "$WORK/usr/libexec/rpcd/luci.campusnet"
chmod 600 "$WORK/etc/config/campusnet"

META="$WORK/lib/apk/packages"
mkdir -p "$META"
printf '/etc/config/campusnet\n' > "$META/$NAME.conffiles"
HASH=$(sha256sum "$WORK/etc/config/campusnet" | awk '{print $1}')
printf '/etc/config/campusnet %s\n' "$HASH" > "$META/$NAME.conffiles_static"

cat > "$SCRIPTS/post-install" << 'EOF'
#!/bin/sh
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*.json
/etc/init.d/rpcd reload 2>/dev/null || /etc/init.d/rpcd restart 2>/dev/null || true
if /etc/init.d/campusnet enabled 2>/dev/null; then
	/etc/init.d/campusnet restart 2>/dev/null || true
fi
if /etc/init.d/landrop enabled 2>/dev/null; then
	/etc/init.d/landrop restart 2>/dev/null || true
fi
exit 0
EOF
cp "$SCRIPTS/post-install" "$SCRIPTS/post-upgrade"

cat > "$SCRIPTS/pre-deinstall" << 'EOF'
#!/bin/sh
/etc/init.d/campusnet stop 2>/dev/null || true
/etc/init.d/landrop stop 2>/dev/null || true
exit 0
EOF
chmod 755 "$SCRIPTS/post-install" "$SCRIPTS/post-upgrade" "$SCRIPTS/pre-deinstall"

"$APK" mkpkg \
	--info "name:$NAME" \
	--info "version:$VER" \
	--info "arch:noarch" \
	--info "description:Native OpenWrt 25.12 CQUPT multi-WAN auth, terminal quota, weighted nftables and CAKE" \
	--info "license:MIT" \
	--info "depends:$DEPS" \
	--script "post-install:$SCRIPTS/post-install" \
	--script "post-upgrade:$SCRIPTS/post-upgrade" \
	--script "pre-deinstall:$SCRIPTS/pre-deinstall" \
	--files "$WORK" \
	--output "$OUT"

echo "Built native APK v3: $OUT"
