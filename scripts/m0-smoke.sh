#!/bin/sh
# M0 冒烟：把 Concord 二进制放到中兴设备上跑通，先不接 prism 的 UCI 开关。
#
# 用法（在设备上执行）：
#   scp concord root@<router>:/tmp/concord
#   ssh root@<router> 'sh /tmp/m0-smoke.sh /tmp/concord'
#
# 判据：脚本最后打印 OK，且 curl 到 API 返回 200。

set -eu

CORE_BIN="${1:-/tmp/concord}"
TARGET_DIR="${2:-/etc/prism/core}"
TARGET="$TARGET_DIR/concord"
API_PORT="${PRISM_API_PORT:-9090}"

say() { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# ---- 1. 平台与运行时依赖 ------------------------------------------------
say "1/7 平台检查"
[ "$(uname -m)" = "aarch64" ] || die "需要 aarch64，当前 $(uname -m)"

need_so() {
	for p in "/usr/lib/$1" "/lib/$1"; do
		[ -e "$p" ] && return 0
	done
	return 1
}
miss=""
need_so "libstdc++.so.6" || miss="$miss libstdcpp"
need_so "libgcc_s.so.1" || miss="$miss libgcc"
if [ -n "$miss" ]; then
	say "缺少运行时库:$miss"
	if command -v opkg >/dev/null 2>&1; then
		opkg update >/dev/null 2>&1 || true
		opkg install $miss || die "安装 $miss 失败，请手动处理"
	elif command -v apk >/dev/null 2>&1; then
		apk add $miss || die "安装 $miss 失败，请手动处理"
	else
		die "没有 opkg/apk，请手动提供 libstdc++.so.6 与 libgcc_s.so.1"
	fi
fi
echo "  运行时库 OK"

# ---- 2. 空间检查 --------------------------------------------------------
say "2/7 空间检查"
AVAIL_KB="$(df -k /overlay 2>/dev/null | awk 'NR==2{print $4}')"
[ -n "${AVAIL_KB:-}" ] || AVAIL_KB="$(df -k / | awk 'NR==2{print $4}')"
echo "  /overlay 可用 ${AVAIL_KB} KiB（二进制约 32 MiB）"
[ "$AVAIL_KB" -ge 40000 ] || echo "  WARNING: 空间不足 40 MiB，建议改用 /tmp/concord 并在开机时重新下载"

# ---- 3. 二进制自检 ------------------------------------------------------
say "3/7 二进制自检（这一步能提前暴露 musl 符号不兼容）"
[ -f "$CORE_BIN" ] || die "找不到 $CORE_BIN"
chmod +x "$CORE_BIN"
if ! out="$("$CORE_BIN" run -h 2>&1)"; then
	printf '%s\n' "$out" | head -5
	die "concord 无法执行（若出现 symbol not found / Error relocating，说明 musl loader 不兼容，转自建版）"
fi
printf '%s\n' "$out" | head -1
printf '%s\n' "$out" | grep -q 'Usage: concord' || die "输出里没有 'Usage: concord'，可能不是 concord 二进制"
echo "  自检通过"

# ---- 4. 安装到位 --------------------------------------------------------
say "4/7 安装到 $TARGET"
mkdir -p "$TARGET_DIR"
if [ "$CORE_BIN" != "$TARGET" ]; then
	cp "$CORE_BIN" "$TARGET.new"
	mv "$TARGET.new" "$TARGET"
fi
chmod +x "$TARGET"
"$TARGET" run -h >/dev/null 2>&1 || die "$TARGET 不可执行"
echo "  已安装，sha256=$(sha256sum "$TARGET" | cut -d' ' -f1)"

# ---- 5. 切内核 ----------------------------------------------------------
say "5/7 切换 prism 内核为 concord"
uci set prism.config.core_type='concord'
uci set prism.config.concord_core_path="$TARGET"
uci commit prism
echo "  $(uci get prism.config.core_type) -> $(uci get prism.config.concord_core_path)"

# ---- 6. 重启 ------------------------------------------------------------
say "6/7 重启 prism"
/etc/init.d/prism restart || die "prism 重启失败，查看 logread -e prism"
sleep 4

# ---- 7. 验证 ------------------------------------------------------------
say "7/7 验证"
SECRET="$(uci -q get prism.config.secret || true)"
if [ -n "${SECRET:-}" ]; then
	code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SECRET" \
		"http://127.0.0.1:$API_PORT/" 2>/dev/null || echo 000)"
else
	code="$(curl -s -o /dev/null -w '%{http_code}' \
		"http://127.0.0.1:$API_PORT/" 2>/dev/null || echo 000)"
fi
echo "  API http://127.0.0.1:$API_PORT/ -> $code"

ps w 2>/dev/null | grep -E '[c]oncord' | head -3 || true
free 2>/dev/null | head -2 || head -2 /proc/meminfo

if [ "$code" = "200" ]; then
	printf '\nOK: concord 已在运行，API 可用。继续看 /status 页确认 core_type=concord。\n'
else
	printf '\nFAIL: API 未响应（$code）。排查顺序：\n'
	echo "  logread -e prism | tail -30"
	echo "  cat /var/run/prism/concord/config.yaml | head -20"
	echo "  $TARGET run -d /var/run/prism/concord -c /var/run/prism/config.yaml   # 前台看报错"
	exit 1
fi