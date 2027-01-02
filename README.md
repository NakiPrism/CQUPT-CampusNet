# CampusNet AX6000

> 专为 **OpenWrt / ImmortalWrt 25.12** 打造的纯原生校园网多线并发认证、终端额度可视化、自服务管理、加权负载均衡与 CAKE 队列控制套件（适配重庆邮电大学 CQUPT Dr.COM 校园网与京东云百里 AX6000 等设备）。

![Version](https://img.shields.io/badge/version-v3.0.21-blue)
![Target](https://img.shields.io/badge/OpenWrt%20%2F%20ImmortalWrt-25.12%20(kernel%206.12)-brightgreen)
![Arch](https://img.shields.io/badge/arch-noarch-lightgrey)
![Stack](https://img.shields.io/badge/stack-ucode%20%2B%20uloop%20%2B%20rtnl%20%2B%20LuCI%20JS-orange)
![License](https://img.shields.io/badge/license-MIT-green)

---

## 背景与适用场景

在重庆邮电大学（CQUPT）宿舍校园网环境下：
- 每个校园网账号同时最多在线 **1 台电脑 + 1 台手机**，单线上下行限速约 **50 Mbps**；
- 希望在单物理 WAN 口路由器（如 **京东云百里 AX6000 / MT7986A**）上通过 MACVLAN 聚合多条线路（4–20 线），清晰管理室友账号归属与终端名额，并避免旧版多拨方案（`node` / `python3` / `luci-compat` / `iptables`）带来的高内存占用与兼容问题。

**实机表现（百里 AX6000 · ImmortalWrt 25.12）**：
- 4 线裸跑测速约 **195 Mbps**（97.5% 聚合效率），开启每线 50M CAKE 约 **170 Mbps**；
- **实测双栈 8 线（8 IPv4 + 8 IPv6）全在线并发**：配合 `dl12345/mwan3`（`mwan3-nft 3.6+`），实现 IPv4（TCP + UDP/QUIC）与 IPv6 双栈原生 `nftables` 负载均衡；
- **原生事件驱动 + 零 fork Netlink 引擎（v3.0）**：后端采用 25.12 原生内置 `ucode` + `uloop` + `rtnl` + `rpcd` + 原生 LuCI JS，打包体积仅 **~80 KB**（含 LanDrop），`noarch` 全架构通用。

---

## 核心特性

### 1. 纯原生轻量架构 & 闪存友好
- **零重型/旧版依赖**：不依赖 `node`、`jsdom`、`python3`、`luci-compat`、`sqm-scripts` 或旧版 `iptables`。
- **保护路由器 eMMC / Flash 寿命**：运行日志、状态快照、临时锁文件全部驻留在 `/var/run/campusnet`（内存盘 `/tmp`），仅在保存配置时写入 `/etc/config/campusnet` 与 `/etc/campusnet/secrets/`。

### 2. 多协议 Dr.COM 直连与凭据隔离
- **默认 `acsetting_post`**：直连 `:801/eportal/?c=ACSetting&a=Login&url=drappall`，通过 `,0,` + `R6=0` 与 `,1,` + `R6=1` 精准注册 `#PC` / `#移动终端`，同账号双终端实测可稳定同时在线。
- **多协议备用**：内置 Dr.COM v4.5.2 加密协议 `portal_xor`（`:803`，Base64 + XOR `0x29`）与 `portal_plain`（`:801` GET）。
- **防共享子网串线**：登录前先向门户校验 `chkstatus` 返回的 `v4ip == 本口 IPv4`，防止共享 `/17` 子网跨口误认证。
- **凭据只写不读**：有 `openssl-util` 时采用 **AES-256-CBC PBKDF2** 加密落盘，密码全程经 `curl -K -` stdin 传递，绝不出现在进程参数、日志或任何 RPC 响应中。

### 3. 「1 电脑 + 1 手机」额度管理与一键配对
- **可视化归属面板**：每条线路展示归属人、完整账号、门户实测在线 UID（与配置不符标红只读）、终端徽章（💻 电脑 / 📱 手机）、实时上下行速率、RTT 延迟与 CAKE 统计。
- **强冲突校验**：后端强制校验 `(账号@运营商, 终端类型)` 唯一性，阻止误绑同终端名额导致互踢。
- **一键配对另一终端**：在概览页点击「`+ 配对手机` / `+ 配对电脑`」，后台自动创建配套 MACVLAN 虚拟口并在服务端复制加密凭据，**无需重输密码**。
- **临时释放名额**：支持「注销并暂停 / 恢复」，室友临时要用自己设备直连校园网时一键让出名额，不会被守护进程自动顶回。

### 4. 重邮自服务集成（实查 + 精准踢旧）
- 内置 [selfservice.uc](root/usr/lib/campusnet/selfservice.uc) 对接重邮自服务（`https://202.202.32.120:8443/Self`）：
  - **查自服务**：实时查看该账号在学校侧登记的在线 IP、MAC 与真实终端类型，支持按会话单点踢下线；
  - **踢旧重登**：仅踢出与当前线路**同终端类型且非本口 IP** 的旧会话，绝不误伤另一终端名额；
  - **可选冲突自动踢旧**：内置 **180 秒冷却** 防循环；
  - **严格安全边界**：如遇图形验证码立即中止并提示，不尝试绕过验证码。

### 5. `uloop` 事件驱动、`rtnl` 零 fork 与防串线探测
- **原生 `uloop` 守护进程 + `rtnl` Netlink 直读**：`daemon.uc` 基于 `libubox uloop` 信号与定时器驱动，通过 `ucode-mod-rtnl` 直读内核策略规则与双栈地址、通过 `/var/run/mwan3track/` 内存盘直读线路状态与延迟/丢包，大幅减少外部子进程开销。
- **多路并行探测**：`worker.uc` 并发巡检（默认 4 并发），配合 `hotplug.d` 事件触发与错峰随机抖动防雪崩；链路正常但连续 2 轮无 IPv4 时自动触发 `ubus` DHCP `renew`。
- **`mwan3 OUTPUT` 防误标**：外网探测自动加载 `/lib/mwan3/libwrap_mwan3_sockopt.so.1.0` 并附带 `FWMARK=0x3f00`，规避 `mwan3` 随机改写本机出站标记导致的探测超时。
- **双栈无感增删虚拟线**：增删 MACVLAN（默认 `vepa` 模式 + 真随机本地管理 MAC `02:ca:...`）自动配置 `mwan3` 链路质量检测（`check_quality=1`），并可选自动创建配套 IPv6 多线接口（`<iface>_6`，唯一 DUID-LL + `sourcefilter=1` + `balanced6`）。

### 6. 原生 `mwan3-nft` 双栈均衡 & 低延迟 `CAKE`
- **推荐 `mwan3_native` 模式（适配 `mwan3-nft 3.6+`）**：由 `table inet mwan3` 单通完成 **IPv4 TCP + UDP/QUIC + IPv6** 全部流量的 `numgen` 加权均衡，消除重复 `prerouting` 打标开销；同时保留 `weighted_rr` 兼容旧版 `mwan3 2.12`。
- **上下行 `CAKE` 校园网低延迟调优**：下行经 `ifb`（`cnq0..19`）启用 `ingress ethernet diffserv4 nat dual-dsthost rtt 30ms`，上行启用 `ack-filter ethernet diffserv4 nat dual-srchost rtt 30ms`（RTT 可在设置页切换 `30ms/50ms/100ms`）；多线并发时父物理口上传带宽自动按活跃线路总上传扩容（上限 `2400mbit`）。

### 7. LanDrop 局域网文件快传（可选，v3.0.4 起随包提供，v3.0.5 增加手机安全下载）
- **零依赖网页文件服务**：`ucode` + 原生 `socket` 实现，直接流式读写磁盘（`/mnt/mmcblk0p7/share`），支持拖拽多文件上传、目录浏览、新建/重命名/删除、图片/视频/音频/PDF/文本预览，以及文本快传（最近 30 条）。
- **4 个 procd worker + `SO_REUSEPORT`**：单进程 `ucode` 改为 4 个共享端口的 worker，内核分发连接；大文件传输不再阻塞页面和其他客户端。
- **安全加固**：`realpath` 校验目标路径防止符号链接逃出共享目录；所有 `POST` 接口要求 `X-Landrop: 1` 请求头（防跨站请求伪造）；上传的 HTML/SVG 预览通过 CSP `sandbox` 禁止脚本执行；输出 `nosniff` / `no-referrer` / `X-Frame-Options` 响应头；界面文件列表用 `data-*` + 事件委托渲染，文件名中的特殊字符不再进入内联脚本；快传记录与上传临时文件使用唯一名并加锁。
- **默认不随插件自动启用**：包内提供 `/etc/init.d/landrop`，可按需 `enable`/`start`；仅监听 `192.168.1.1:8088`（LAN 侧，无登录鉴权，依赖防火墙隔离 WAN）。
- **手机安全下载（v3.0.5）**：Android 等手机浏览器会拦截 HTTP 页面中的 APK/EXE 下载并提示“无法安全下载”。LandDrop 对 APK/APKS/APKM/XAPK/EXE/MSI/BAT/CMD/SCR/PS1/JAR/DMG/PKG/IPA/DEB/RPM 等类型提供“手机安全下载”按钮，服务端以 `application/octet-stream` 输出并在文件名后追加 `.bin`（`/api/download?path=...&safe=1`）；下载完成后在手机文件管理中把 `.bin` 后缀去掉即可安装或使用。普通“下载”仍保留原 MIME 与文件名。

---

## 架构概览

```mermaid
flowchart LR
    UI["LuCI 前端视图<br/>overview / lines / settings.js"] -->|ubus RPC| RPCD["rpcd 后端<br/>luci.campusnet"]
    HOTPLUG["hotplug.d<br/>95-campusnet"] -->|SIGUSR1| DAEMON["并行守护进程<br/>daemon.uc"]
    RPCD -->|SIGHUP / SIGUSR1| DAEMON
    DAEMON -->|并发池 max_parallel=4| WORKER["单线巡检认证<br/>worker.uc"]
    WORKER --> PORTAL["Dr.COM 认证<br/>portal.uc"]
    WORKER --> SELF["自服务踢旧<br/>selfservice.uc"]
    RPCD --> NET["MACVLAN / fw4 / mwan3<br/>network.uc"]
    DAEMON --> TRAFFIC["nftables 均衡 + CAKE<br/>traffic.uc"]
    RPCD --> VAULT["AES-256-CBC 凭据库<br/>vault.uc"]
    WORKER --> VAULT
```

### 目录结构

```text
campusnet-ax6000/
├── build.py                         # 打包脚本（支持原生 apk mkpkg v3 与纯 Python APK v2）
├── tests/
│   ├── test_project.py              # 离线验证与契约测试套件（28 项全量校验）
│   ├── frontend_smoke.js            # 前端冒烟测试（模拟 LuCI 加载器渲染三页，node 运行，CI 执行）
│   └── test_runtime_behavior.uc     # 路由器端 ucode 行为校验（clamp/凭据/curl 配置）
├── tools/
│   ├── check-ucode.sh               # 路由器端 ucode -c 全量语法校验脚本
│   ├── pack-v3-on-router.sh         # 路由器/Linux 端打包原生 APK v3 脚本
│   └── landrop/                     # LanDrop 源文件（landrop.uc / index.html / app.js / landrop.init，与 root/ 内副本保持一致）
└── root/
    ├── etc/
    │   ├── config/campusnet         # 默认 UCI 配置（含 conffiles 升级保护）
    │   ├── init.d/campusnet         # procd 服务脚本
    │   ├── init.d/landrop           # LanDrop procd 服务脚本（4 workers，可选启用）
    │   └── hotplug.d/iface/95-campusnet
    └── usr/
        ├── lib/campusnet/
        │   ├── common.uc            # 公共工具、编码、原子锁、UCI/ubus、冲突校验
        │   ├── validate.uc          # 纯参数校验：全局/线路数值范围、枚举与地址校验（rpcd 共用）
        │   ├── vault.uc             # 只写不读加密凭据库 & 服务端安全复制
        │   ├── portal.uc            # Dr.COM 多协议客户端 & FWMARK=0x3f00 外网探测
        │   ├── selfservice.uc       # 重邮自服务在线查询 & 精准踢旧客户端
        │   ├── network.uc           # MACVLAN、fw4 wan 区域与 mwan3 管理
        │   ├── traffic.uc           # inet campusnet 加权均衡 & 上下行 CAKE 队列
        │   ├── worker.uc            # 单线并发探测/认证/自愈执行器
        │   ├── daemon.uc            # 事件驱动并行守护进程
        │   └── portal_cleanup.uc    # 临时门户选路 pref 951 规则的独立到期兜底清理器
        ├── libexec/rpcd/luci.campusnet
        ├── share/landrop/           # LanDrop 运行文件（landrop.uc + index.html + app.js）
        ├── share/luci/menu.d/luci-app-campusnet.json
        ├── share/rpcd/acl.d/luci-app-campusnet.json
        └── www/luci-static/resources/view/campusnet/
            ├── common.js            # 共享模块：RPC 声明、格式化、徽章、通知/错误处理、按钮态、表单控件
            ├── overview.js          # 运行概览（骨架一次构建 + 单元格增量刷新）、额度总览、自服务弹窗、临时门户选路
            ├── lines.js             # 线路与认证管理（受控表单 + 字段级校验、保存后局部刷新）、一键导入 MWAN3
            └── settings.js          # 全局参数（字段级校验）、结构化一键诊断、脱敏报告导出、日志过滤/刷新
```

---

## 安装与部署（OpenWrt / ImmortalWrt 25.12）

### 1. 安装路由器前置依赖

在路由器 SSH 中执行：

```sh
apk update
apk add luci-base ucode ucode-mod-fs ucode-mod-uci ucode-mod-ubus \
    ucode-mod-rtnl ucode-mod-uloop \
    rpcd curl mwan3 firewall4 nftables \
    kmod-macvlan kmod-ifb kmod-sched-core kmod-sched-cake tc-tiny \
    openssl-util
```

> `openssl-util` 为可选推荐项：安装后自动启用 `AES-256-CBC PBKDF2` 加密存储凭据；未安装时自动降级为 `0600` 权限隔离文件。

### 2. 部署插件文件

#### 方式 A：直接同步文件上机（推荐，兼容所有 25.12 固件）

> 部分 ImmortalWrt 25.12 固件内置的 `apk-mbedtls` 会拒绝未签名纯 Python 生成的 v2 `.apk` 包，直接同步 `root/` 目录文件是最稳妥的部署方式。

在 **Windows PowerShell** 中使用传统 SCP 模式（`-O`）：

```powershell
scp -O -r .\root\* root@192.168.1.1:/
```

随后在 **路由器 SSH** 中清理可能的 CRLF 换行符、补齐权限并校验启动：

```sh
find /etc/init.d/campusnet /etc/hotplug.d/iface/95-campusnet /etc/config/campusnet \
     /usr/lib/campusnet /usr/libexec/rpcd/luci.campusnet \
     /usr/share/luci/menu.d/luci-app-campusnet.json \
     /usr/share/rpcd/acl.d/luci-app-campusnet.json \
     /www/luci-static/resources/view/campusnet -type f -exec sed -i 's/\r$//' {} +

chmod 755 /etc/init.d/campusnet /etc/hotplug.d/iface/95-campusnet \
          /usr/lib/campusnet/daemon.uc /usr/lib/campusnet/worker.uc /usr/lib/campusnet/portal_cleanup.uc \
          /usr/libexec/rpcd/luci.campusnet
chmod 600 /etc/config/campusnet

# 语法自检（全部输出 OK 即通过）
for f in /usr/lib/campusnet/daemon.uc /usr/lib/campusnet/worker.uc /usr/lib/campusnet/portal_cleanup.uc /usr/libexec/rpcd/luci.campusnet; do
    ucode -c "$f" && echo "OK: $f"
done

# 启用并启动服务
/etc/init.d/rpcd restart
/etc/init.d/campusnet enable
/etc/init.d/campusnet restart
```

#### 方式 B：打包原生 APK v3 安装（Linux / 带完整 `apk mkpkg` 环境）

```sh
sh tools/pack-v3-on-router.sh
# 上传到路由器后安装：
apk add --allow-untrusted /tmp/luci-app-campusnet-ax6000-3.0.21-r1-v3.apk
/etc/init.d/rpcd restart
/etc/init.d/campusnet enable && /etc/init.d/campusnet restart
```

### 3. 首次配置

1. 刷新 LuCI 管理后台，进入 **服务 → CampusNet 聚合**；
2. 在 **线路与认证** 中编辑主口 `wan`，填写归属人、学号/账号、运营商、终端类型与密码；
3. 点击 **＋ 新增虚拟线路**（或先在概览页对已有账号点击 **+ 配对手机 / + 配对电脑** 一键复用密码创建配套线）；
4. 如需自动负载均衡与队列控制，进入 **高级设置** 开启「启用流控模块」并点击「保存并应用」。
5. 可选：启用 LanDrop 文件快传：`/etc/init.d/landrop enable && /etc/init.d/landrop start`，然后浏览器访问 `http://192.168.1.1:8088`（共享目录 `/mnt/mmcblk0p7/share`）。

---

## 调优与排坑指南

- **关闭 Flow Offloading**：若在「网络 → 防火墙」开启了软件或硬件流量分载（Flow Offloading），流量可能绕过 `nftables` TCP 加权分流或 `CAKE` 队列。概览页与「一键诊断」会自动检测并给出提示。
- **高带宽多线（8–15 线，400–750 Mbps）建议**：当总带宽超过 300 Mbps 时，建议在「高级设置」中关闭 CAKE 队列，仅保留 `mwan3_native` 原生均衡（或旧版 `weighted_rr`）以释放更多 CPU 余量并跑满聚合带宽；4 线以下对延迟敏感（游戏/语音）可保持开启 CAKE `diffserv4`。
- **门户与自服务防串线**：插件会自动在 `mwan3` 中置顶 `campus_portal`（`192.168.200.0/24`）和 `campus_self`（`202.202.32.0/24`）直连规则（`use_policy='default'`），避免访问认证页或自服务被均衡到其他接口。
- **常用命令行诊断**：
  ```sh
  ubus call luci.campusnet diagnose
  ubus call luci.campusnet status
  ubus call luci.campusnet traffic_sync
  ubus call luci.campusnet self_online '{"iface":"wan"}'
  mwan3 interfaces
  nft list table inet campusnet
  tc -s qdisc show | grep -A1 cake
  ```

---

## 本地开发与离线测试

本项目提供零路由器依赖的本地构建与静态/契约测试脚本（需要 Python 3）：

```sh
python3 build.py
python3 tests/test_project.py
```

在路由器上可运行全量字节码编译校验：

```sh
sh tools/check-ucode.sh
```

---

## 安全与免责声明

- 本项目仅供校园网个人合法账号的路由器自动化认证与多线管理使用，请严格遵守所在高校及运营商的网络使用规范。
- 本项目**不包含**任何绕过图形验证码（CAPTCHA）、破解账号或突破计费限制的功能；自服务遇到验证码时会自动停止操作。

## License

本项目基于 [MIT License](LICENSE) 开源。
