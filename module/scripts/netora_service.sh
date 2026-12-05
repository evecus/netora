#!/system/bin/sh
# netora 开机自启：等 boot_completed 后拉起常驻守护进程，并启动 inotifyd watcher。
# 模块被禁用（disable 文件存在）时不拉起；模块启用由 inotifyd 回调负责。

DATA=/data/adb/netora
DAEMON="$DATA/scripts/netora-daemon.sh"
MODULE_DIR=/data/adb/modules/netora
[ -n "$(magisk -v 2>/dev/null | grep -i lite)" ] && MODULE_DIR=/data/adb/lite_modules/netora

(
  # 等开机完成
  until [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; do
    sleep 2
  done

  # 模块未被禁用才拉起守护进程
  if [ ! -f "$MODULE_DIR/disable" ]; then
    "$DAEMON" start
  fi

  # watcher：监听模块目录的 disable 文件创建/删除 → 启停守护进程
  # inotifyd 回调参数: $1=events(n=创建,d=删除) $2=dir $3=file
  inotifyd "$DATA/scripts/netora.inotify" "$MODULE_DIR" >/dev/null 2>&1 &
) &
