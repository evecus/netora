#!/system/bin/sh
# netora 开机自启 + inotifyd watcher
# 模块开关（disable 文件）变化 → 自动启停代理；WebUI 启停走同一 CLI。

DATA=/data/adb/netora
CLI="$DATA/bin/netora"
MODULE_DIR=/data/adb/modules/netora
[ -n "$(magisk -v 2>/dev/null | grep -i lite)" ] && MODULE_DIR=/data/adb/lite_modules/netora

# 等开机完成 + 用户解锁（packages.list 就绪，UID 查询需要）
(
  until [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; do sleep 2; done
  i=0
  while [ ! -f /data/system/packages.list ] && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done

  # 模块被禁用则不自动启动
  if [ ! -f "$MODULE_DIR/disable" ]; then
    "$CLI" start >/dev/null 2>&1
  fi

  # watcher：监听模块目录的 disable 文件（n=创建/移动进，d=删除）
  # inotifyd 事件会回调 netora.inotify <events> <dir> <file>
  inotifyd "$DATA/scripts/netora.inotify" "$MODULE_DIR" >/dev/null 2>&1 &
) &
