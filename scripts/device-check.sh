#!/bin/sh
# 在路由器上采集状态，用来判断 M0/M1 是否真的通过（只读，不改任何配置）。
#
# 用法：ssh root@<router> 'sh -s' < device-check.sh

CTL="${PRISM_CTL:-/usr/libexec/prism/prism-ctl}"
RUNTIME_DIR="$(uci -q get prism.config.runtime_dir 2>/dev/null || true)"
[ -n "${RUNTIME_DIR:-}" ] || RUNTIME_DIR="/var/run/prism"

hr() { printf '\n===== %s =====\n' "$*"; }

hr "1. UCI 配置"
for k in core_type core_path singbox_core_path concord_core_path concord_github_repo storage_dir; do
	printf '  %-22s %s\n' "$k" "$(uci -q get "prism.config.$k" || echo '(unset)')"
done

hr "2. 内核二进制槽位"
for p in "/etc/prism/core/mihomo" "/etc/prism/core/sing-box" "/etc/prism/core/concord"; do
	if [ -x "$p" ]; then
		printf '  %-32s %s bytes\n' "$p" "$(wc -c <"$p")"
	else
		printf '  %-32s (absent)\n' "$p"
	fi
done

if [ -x /etc/prism/core/concord ]; then
	hr "3. concord 可执行性（-v 会卡住，这里只用 run -h）"
	timeout 5 /etc/prism/core/concord run -h 2>&1 | head -3 || echo "  执行失败（符号不兼容？）"
fi

hr "4. prism-ctl status（关键字段）"
if [ -x "$CTL" ]; then
	"$CTL" status 2>/dev/null | tr ',' '\n' | tr -d '"{}' |
		sed 's/^ *//' | grep -E '^(core_type|core_bin|core_version|core_bytes|concord_|singbox_|mihomo_|running|pid|cache)' || echo "  (status 无输出)"
else
	echo "  未找到 $CTL"
fi

hr "5. 进程"
ps w 2>/dev/null | grep -E '[c]oncord|[m]ihomo|[s]ing-box' | head -5 || echo "  (无内核进程)"

hr "6. 数据面"
if command -v nft >/dev/null 2>&1; then
	echo "  nft 规则数：$(nft list table inet prism 2>/dev/null | grep -c . || echo 0) 行"
	nft list chain inet prism prerouting 2>/dev/null | head -6 || true
else
	echo "  (无 nft)"
fi
echo "  ip rule:"
ip rule show 2>/dev/null | head -6 || true

hr "7. 运行时目录"
ls -l "$RUNTIME_DIR" 2>/dev/null | head -10 || echo "  (无 $RUNTIME_DIR)"
[ -f "$RUNTIME_DIR/concord/config.yaml" ] && echo "  concord home 里有 config.yaml（预期存在）"
[ -L "$RUNTIME_DIR/concord/ui" ] && echo "  面板软链：$(readlink "$RUNTIME_DIR/concord/ui")"

hr "8. 内存"
free -m 2>/dev/null | head -3 || head -3 /proc/meminfo