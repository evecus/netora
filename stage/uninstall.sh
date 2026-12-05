#!/system/bin/sh
# 卸载前先停代理：清规则 + 杀核心，防止残留规则导致断网

DATA=/data/adb/netora
CLI="$DATA/bin/netora"

[ -x "$CLI" ] && "$CLI" stop >/dev/null 2>&1

# 清理 service
rm -f /data/adb/service.d/netora_service.sh
rm -f /data/adb/ksu/service.d/netora_service.sh

# 清理 inotifyd watcher
for pid in $(pidof inotifyd 2>/dev/null); do
  grep -q "netora.inotify" /proc/${pid}/cmdline 2>/dev/null && kill ${pid} 2>/dev/null || true
done

# 保留用户数据（配置/profile/日志），如需完全清除请手动 rm -rf /data/adb/netora
