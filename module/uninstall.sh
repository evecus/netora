#!/system/bin/sh
# 卸载：停守护进程 → 杀 watcher → 删开机脚本与数据目录。
DATA=/data/adb/netora
DAEMON="$DATA/scripts/netora-daemon.sh"

[ -x "$DAEMON" ] && "$DAEMON" stop

for pid in $(pidof inotifyd 2>/dev/null); do
  grep -q "netora.inotify" "/proc/$pid/cmdline" 2>/dev/null && kill -9 "$pid" 2>/dev/null
done

rm -f /data/adb/service.d/netora_service.sh
rm -f /data/adb/ksu/service.d/netora_service.sh
rm -rf "$DATA"
