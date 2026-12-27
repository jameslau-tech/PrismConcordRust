#!/bin/sh
# 稳定性采样：每 60 秒一行，观察 concord 的内存/线程/负载走势。
# 用法：sh prism-watch.sh start|stop|show [行数]
#
# 字段：time,rss_kb,threads,mem_used_mb,mem_avail_mb,npu_rx_pkts,load1
# 说明：busybox 的 free 即使带 -m 也可能输出 KB，这里统一除 1024 归一到 MB。

LOG=/tmp/prism-watch.csv
PIDF=/tmp/prism-watch.pid
CTL=/usr/libexec/prism/prism-ctl

sample() {
	pid="$(pidof concord 2>/dev/null | awk '{print $1}')"
	rss=""; thr=""
	if [ -n "$pid" ] && [ -r "/proc/$pid/status" ]; then
		rss="$(awk '/^VmRSS/{print $2}' "/proc/$pid/status" 2>/dev/null)"
		thr="$(awk '/^Threads/{print $2}' "/proc/$pid/status" 2>/dev/null)"
	fi

	mem="$(free -m 2>/dev/null | awk '/^Mem:/{printf "%d,%d", $3/1024, ($4+$6)/1024}')"

	st="$($CTL status 2>/dev/null)"
	rx="$(printf '%s' "$st" | grep -o 'rx_xmit_packets=[0-9]*' | head -1 | cut -d= -f2)"
	[ -n "$rx" ] || rx="?"

	printf '%s,%s,%s,%s,%s,%s\n' "$(date +%H:%M:%S)" "${rss:-}" "${thr:-}" "$mem" "$rx" \
		"$(awk '{print $1}' /proc/loadavg)" >> "$LOG"
}

loop() {
	while :; do
		sample
		sleep 60
	done
}

case "${1:-start}" in
start)
	if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
		echo "已在运行 pid=$(cat "$PIDF")"
		exit 0
	fi
	[ -f "$LOG" ] || echo "time,rss_kb,threads,mem_used_mb,mem_avail_mb,npu_rx_pkts,load1" > "$LOG"
	sample
	loop >/dev/null 2>&1 &
	echo $! > "$PIDF"
	echo "已启动 pid=$! 日志=$LOG"
	;;
stop)
	if [ -f "$PIDF" ]; then
		kill "$(cat "$PIDF")" 2>/dev/null
		rm -f "$PIDF"
		echo "已停止"
	fi
	;;
show)
	head -1 "$LOG" 2>/dev/null
	tail -n "${2:-15}" "$LOG" 2>/dev/null
	;;
*)
	sample
	cat "$LOG" 2>/dev/null | tail -5
	;;
esac