#!/system/bin/sh
# netora 安装脚本（Magisk / KernelSU / APatch 通用）
# 升级不覆盖用户数据：netora.db、profiles/、run/、log/ 全部保留。

SKIPUNZIP=0
ASH_STANDALONE=1

DATA=/data/adb/netora

# service.d 路径：老版 KSU 用 ksu/service.d，其余（Magisk/新版 KSU/APatch）用 service.d
if [ "$KSU" = true ] && [ "$KSU_VER_CODE" -lt 10683 ]; then
  service_dir="/data/adb/ksu/service.d"
else
  service_dir="/data/adb/service.d"
fi
mkdir -p "$service_dir"

if [ "$BOOTMODE" != true ]; then
  ui_print "! 请在 Magisk/KSU/APatch Manager 中刷入"
fi

# 二进制由 CI 以 aarch64-linux-android 交叉编译，仅支持 arm64 设备。
if [ "$ARCH" != "arm64" ]; then
  abort "! 不支持的架构：$ARCH（仅支持 arm64 / aarch64）"
fi
# 透明代理依赖 iptables + ip rule；缺失时给出明确提示（不阻止安装）。
for _c in ip iptables; do
  command -v "$_c" >/dev/null 2>&1 || ui_print "! 未找到命令：$_c，透明代理功能将不可用"
done

ui_print "- 安装 netora（常驻面板 127.0.0.1:19990）"

mkdir -p "$DATA/bin" "$DATA/scripts" "$DATA/profiles" "$DATA/firewall" "$DATA/run" "$DATA/log/run_tmp"

# ── 二进制：留在模块目录（$MODPATH/bin/netora，重启后即 /data/adb/modules/netora/bin/netora）──
# 随模块升级/卸载自动替换/删除。$DATA/bin 只留给用户自己放代理核心。
if [ ! -f "$MODPATH/bin/netora" ]; then
  abort "! 模块包中缺少 bin/netora"
fi
set_perm "$MODPATH/bin/netora" 0 0 0755
# 清理旧版本放在数据目录里的二进制，避免误用
rm -f "$DATA/bin/netora"
for s in netora-daemon.sh netora.inotify; do
  if [ -f "$MODPATH/scripts/$s" ]; then
    cp -f "$MODPATH/scripts/$s" "$DATA/scripts/$s"
    chmod 0700 "$DATA/scripts/$s"
  fi
done

# 开机自启脚本装到 service.d（Magisk/KSU 开机自动执行）
cp -f "$MODPATH/scripts/netora_service.sh" "$service_dir/netora_service.sh"
chmod 0700 "$service_dir/netora_service.sh"
# 模块内的 service 脚本副本也留一份，便于卸载定位（uninstall 会删 service.d）
cp -f "$MODPATH/scripts/netora_service.sh" "$DATA/scripts/netora_service.sh"
chmod 0700 "$DATA/scripts/netora_service.sh"

chown -R root:root "$DATA" 2>/dev/null

# 脚本已复制到数据目录，模块内的副本不再需要（bin/ 必须保留）
rm -rf "$MODPATH/scripts"

# 升级：先停掉旧守护进程（它还在运行 modules/ 下的旧二进制），再启动新的
[ -x "$DATA/scripts/netora-daemon.sh" ] && "$DATA/scripts/netora-daemon.sh" stop >/dev/null 2>&1

# 杀掉本模块旧的 watcher，避免重复
for pid in $(pidof inotifyd 2>/dev/null); do
  grep -q "netora.inotify" "/proc/$pid/cmdline" 2>/dev/null && kill "$pid" 2>/dev/null
done

# 立即启动 watcher（监听模块目录的 disable 文件）
inotifyd "$DATA/scripts/netora.inotify" "$MODPATH" >/dev/null 2>&1 &

# 安装后立刻拉起守护进程（无需重启）
# 此时模块还在 modules_update，重启后才移到 modules，所以显式指定新二进制的位置
NETORA_BIN="$MODPATH/bin/netora" "$DATA/scripts/netora-daemon.sh" start >/dev/null 2>&1

ui_print "- netora 安装完成，面板：http://127.0.0.1:19990"
ui_print "- 默认 enabled=false，请在面板配置核心后启用"
