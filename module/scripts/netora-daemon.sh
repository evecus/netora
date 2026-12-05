#!/system/bin/sh
# netora 守护进程启停（幂等），供 service.sh 与 inotifyd 回调共用。
# 守护进程自身写 pid 到 $DATA/log/run_tmp/netora-daemon.pid，
# 收到 SIGTERM 后优雅退出：停核心 + 清防火墙规则 + 关 HTTP 面板。

DATA=/data/adb/netora

# 二进制随模块存放：/data/adb/modules/netora/bin/netora（Magisk Lite 为 lite_modules）。
# 安装过程中模块还在 modules_update 里、重启后才挪过去，此时由 customize.sh 通过 NETORA_BIN 指定。
MODULE_DIR=/data/adb/modules/netora
[ -n "$(magisk -v 2>/dev/null | grep -i lite)" ] && MODULE_DIR=/data/adb/lite_modules/netora
BIN="${NETORA_BIN:-$MODULE_DIR/bin/netora}"

# 从 service.d / inotifyd 启动时环境极简：补全 PATH（ip / iptables / ipset 等），
# 并设置时区（Android 没有 /etc/localtime，否则日志与定时任务按 UTC）。
export PATH="$PATH:/system/bin:/system/xbin:/vendor/bin:/data/adb/magisk:/data/adb/ksu/bin:/data/adb/ap/bin:$DATA/bin:$MODULE_DIR/bin"
if [ -z "$TZ" ]; then
  _tz=$(getprop persist.sys.timezone 2>/dev/null)
  [ -n "$_tz" ] && export TZ="$_tz"
fi
PIDFILE="$DATA/log/run_tmp/netora-daemon.pid"
LOG="$DATA/log/daemon.out"

is_running() {
  [ -f "$PIDFILE" ] || return 1
  pid=$(cat "$PIDFILE" 2>/dev/null)
  [ -n "$pid" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  return 0
}

start() {
  if is_running; then
    return 0
  fi
  [ -f "$BIN" ] || return 1
  [ -x "$BIN" ] || chmod 0755 "$BIN" 2>/dev/null
  [ -x "$BIN" ] || return 1
  mkdir -p "$DATA/log/run_tmp"
  rm -f "$PIDFILE"
  # 后台常驻；stdout/stderr 落 daemon.out（日志主体由程序自己写 app.log）
  nohup "$BIN" >>"$LOG" 2>&1 &
  # 等待 pid 文件出现（程序启动后写）
  i=0
  while [ $i -lt 20 ]; do
    if is_running; then
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  return 1
}

stop() {
  if ! is_running; then
    rm -f "$PIDFILE"
    return 0
  fi
  pid=$(cat "$PIDFILE")
  kill -TERM "$pid" 2>/dev/null
  # 等程序优雅退出（它会清理规则与核心）
  i=0
  while [ $i -lt 15 ]; do
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
    i=$((i + 1))
  done
  # 超时则强杀（兜底，避免残留）
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid" 2>/dev/null
  fi
  rm -f "$PIDFILE"
  return 0
}

case "$1" in
  start)  start ;;
  stop)   stop ;;
  status) is_running && echo "running" || echo "stopped" ;;
  *)      echo "usage: $0 {start|stop|status}" >&2; exit 2 ;;
esac
