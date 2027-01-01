include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-campusnet-ax6000
PKG_VERSION:=3.0.17
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_MAINTAINER:=NakiPrism

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-campusnet-ax6000
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=CQUPT multi-WAN auth, quota, self-service, nftables balancer and CAKE manager
  PKGARCH:=all
  DEPENDS:=+luci-base +ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus \
    +ucode-mod-rtnl +ucode-mod-uloop \
    +rpcd +curl +mwan3 +firewall4 +nftables \
    +kmod-macvlan +kmod-ifb +kmod-sched-core +kmod-sched-cake +tc-tiny
endef

define Package/luci-app-campusnet-ax6000/description
  Native OpenWrt/ImmortalWrt 25.12 CQUPT multi-WAN authentication, per-account
  desktop/mobile quota management, Dr.COM self-service session manager, weighted
  nftables TCP load balancer, and per-line CAKE queue manager (pure ucode + LuCI JS).
endef

define Package/luci-app-campusnet-ax6000/conffiles
/etc/config/campusnet
endef

define Build/Prepare
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/luci-app-campusnet-ax6000/install
	$(INSTALL_DIR) $(1)
	$(CP) $(CURDIR)/root/. $(1)/
	chmod 0755 \
		$(1)/etc/init.d/campusnet \
		$(1)/etc/init.d/landrop \
		$(1)/etc/hotplug.d/iface/95-campusnet \
		$(1)/usr/lib/campusnet/daemon.uc \
		$(1)/usr/lib/campusnet/worker.uc \
		$(1)/usr/lib/campusnet/portal_cleanup.uc \
		$(1)/usr/share/landrop/landrop.uc \
		$(1)/usr/libexec/rpcd/luci.campusnet
	chmod 0600 $(1)/etc/config/campusnet
endef

define Package/luci-app-campusnet-ax6000/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*.json
/etc/init.d/rpcd reload 2>/dev/null || /etc/init.d/rpcd restart 2>/dev/null || true
if /etc/init.d/campusnet enabled 2>/dev/null; then
	/etc/init.d/campusnet restart 2>/dev/null || true
fi
if /etc/init.d/landrop enabled 2>/dev/null; then
	/etc/init.d/landrop restart 2>/dev/null || true
fi
exit 0
endef

define Package/luci-app-campusnet-ax6000/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/campusnet stop 2>/dev/null || true
/etc/init.d/landrop stop 2>/dev/null || true
exit 0
endef

$(eval $(call BuildPackage,luci-app-campusnet-ax6000))
