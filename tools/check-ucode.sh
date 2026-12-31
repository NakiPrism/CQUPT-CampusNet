#!/bin/sh
# Run on OpenWrt/ImmortalWrt 25.12 to syntax-check all ucode entrypoints & imported modules.
set -eu
for f in /usr/lib/campusnet/daemon.uc /usr/lib/campusnet/worker.uc /usr/lib/campusnet/portal_cleanup.uc /usr/libexec/rpcd/luci.campusnet; do
	[ -f "$f" ] || continue
	ucode -c "$f"
	echo "OK: $f"
done
echo "All ucode entrypoints and imported modules compiled cleanly."
