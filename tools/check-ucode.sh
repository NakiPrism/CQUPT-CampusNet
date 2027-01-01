#!/bin/sh
# Run on OpenWrt/ImmortalWrt 25.12 to syntax-check all ucode entrypoints & imported modules.
set -eu
for f in /usr/lib/campusnet/daemon.uc /usr/lib/campusnet/worker.uc /usr/lib/campusnet/portal_cleanup.uc /usr/libexec/rpcd/luci.campusnet; do
	[ -f "$f" ] || continue
	ucode -c "$f"
	echo "OK: $f"
done
# Library modules export symbols, so compile them through a temporary import
# manifest instead of compiling each file as a standalone script.
manifest="/tmp/campusnet-ucode-check.$$.uc"
i=0
: > "$manifest"
for f in /usr/lib/campusnet/*.uc; do
	i=$((i + 1))
	printf "import * as mod%s from '%s';\n" "$i" "$f" >> "$manifest"
done
if ! ucode -c "$manifest"; then
	rm -f "$manifest"
	exit 1
fi
rm -f "$manifest"
echo "OK: all /usr/lib/campusnet modules"
echo "All ucode entrypoints and imported modules compiled cleanly."
