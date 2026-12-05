#!/sbin/sh
# netora 安装脚本（Magisk / KernelSU / APatch 通用）
SKIPUNZIP=1
ASH_STANDALONE=1

ui_print() { echo "$1"; }
abort() { ui_print "! $1"; exit 1; }

[ "$BOOTMODE" != true ] && abort "请在 Magisk / KernelSU / APatch Manager 中安装"

# KSU 低版本 service.d 路径差异
if [ "$KSU" = true ] && [ "$KSU_VER_CODE" -lt 10683 ]; then
  service_dir="/data/adb/ksu/service.d"
else
  service_dir="/data/adb/service.d"
fi

# 解压模块本体（跳过 META-INF）
unzip -qo "${ZIPFILE}" -x 'META-INF/*' -d "$MODPATH" || abort "解压失败"

DATA=/data/adb/netora

# ---- 保留用户数据：首次创建，升级不覆盖配置/profile ----
if [ -d "$DATA" ]; then
  ui_print "- 检测到已有数据，保留配置与 profile"
  # 只更新二进制、geoip、watcher 脚本，不碰 netora.yaml / profiles/ / run/
  mkdir -p "$DATA/bin" "$DATA/firewall" "$DATA/scripts"
  cp -f "$MODPATH/bin/netora" "$DATA/bin/netora" 2>/dev/null || true
  cp -f "$MODPATH/firewall/geoip_cn.nft" "$DATA/firewall/" 2>/dev/null || true
  cp -f "$MODPATH/firewall/geoip6_cn.nft" "$DATA/firewall/" 2>/dev/null || true
  cp -f "$MODPATH/scripts/netora.inotify" "$DATA/scripts/netora.inotify" 2>/dev/null || true
  chmod 0700 "$DATA/scripts/netora.inotify" 2>/dev/null || true
  rm -rf "$MODPATH/bin" "$MODPATH/firewall"
else
  mkdir -p "$DATA"
  mv "$MODPATH/bin" "$DATA/bin"
  mv "$MODPATH/firewall" "$DATA/firewall"
  mkdir -p "$DATA/scripts"
  cp -f "$MODPATH/scripts/netora.inotify" "$DATA/scripts/netora.inotify"
  chmod 0700 "$DATA/scripts/netora.inotify"
  ui_print "- 首次安装：数据目录 $DATA"
fi
mkdir -p "$DATA/profiles" "$DATA/run" "$DATA/log"

# ---- 默认配置（仅在缺失时） ----
if [ ! -f "$DATA/netora.yaml" ]; then
  cat > "$DATA/netora.yaml" <<'EOF'
core:
  # 核心完全由用户自定义：把二进制放到任意路径，在 WebUI「启动配置」里填 run_binary / run_args
  profile: ''
  run_binary: ''
  run_args: ''
  run_user_group: root:net_admin
  run_dir: /data/adb/netora/run
  check_args: ''
  # 候选池：仅供参考，可在 WebUI「启动配置 → 候选池」增删；run_binary 不预设，完全自定义
  binary_list:
    - /data/adb/netora/bin/sing-box
    - /data/adb/netora/bin/mihomo
    - /data/adb/netora/bin/ant
  args_list:
    - 'run -c /data/adb/netora/run/config.yaml -D /data/adb/netora/run'
    - '-d /data/adb/netora/run -f /data/adb/netora/run/config.yaml'
    - '-c /data/adb/netora/run/config.yaml'
  start_delay: 0
firewall:
  type: iptables
  comment: netora
  mark_id: 16777216/16777216
  table_id: '2024'
  tun_mark_id: 33554432/33554432
  tun_table_id: '2025'
  nft_path: ''
proxy:
  tcp_method: tproxy
  udp_method: tproxy
  mode: blacklist
  packages: []
  gids: []
  ipv6: true
  bypass_china_mainland_ip: true
  bypass_china_mainland_ip6: false
  ap_list:
    - wlan+
    - ap+
    - rndis+
    - ncm+
    - eth+
  ignore_out_list: []
ports:
  redir: 7891
  tproxy: 7892
  dns: 1053
network:
  fake_ip_range_v4: 198.18.0.0/15
  fake_ip_range_v6: fc00::/18
  fake_ip_ping_hijack: true
  dns_hijack_v6: false
  intranet4:
    - 0.0.0.0/8
    - 10.0.0.0/8
    - 100.64.0.0/10
    - 127.0.0.0/8
    - 169.254.0.0/16
    - 172.16.0.0/12
    - 192.168.0.0/16
    - 224.0.0.0/4
    - 240.0.0.0/4
  intranet6:
    - ::/128
    - ::1/128
    - ::ffff:0:0/96
    - 100::/64
    - 2001:db8::/32
    - fe80::/10
    - ff00::/8
  tun_device: tun0
  dummy_device: netora-dummy
advanced:
  restore_sysctl: true
  manage_ipv6_sysctl: false
  tun_timeout: 30
  tun_interval: 1
  run_log: true
  log_level: info
EOF
  ui_print "- 已生成默认配置（请编辑 proxy 与 core 节）"
fi

# ---- 默认 profile 占位 ----
# 核心类型不固定，不预置任何核心专用配置。
# 请在 WebUI「配置文件」页上传你的核心配置，或在「启动配置」里把 run_args 直接指向已有配置文件。
if [ ! -f "$DATA/profiles/README.txt" ]; then
  cat > "$DATA/profiles/README.txt" <<'EOF'
在此目录放置你的核心配置文件（config.yaml / config.json 等）。
然后在 WebUI「启动配置」页：
1. 填 run_binary = 你的核心二进制绝对路径
2. 填 run_args  = 启动参数（含配置文件路径）
3. 端口需与 netora.yaml 的 ports 节一致
EOF
fi

# ---- 开机 service ----
mkdir -p "$service_dir"
cp -f "$MODPATH/scripts/netora_service.sh" "$service_dir/netora_service.sh"
chmod 0700 "$service_dir/netora_service.sh"

# ---- 权限 ----
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm_recursive "$DATA" 0 0 0755 0600
chmod 0700 "$DATA/bin/netora" 2>/dev/null || true
chmod 0700 "$service_dir/netora_service.sh"

ui_print "- netora 安装完成"
ui_print "- 打开 KernelSU Manager → 模块 → netora → WebUI 配置"
