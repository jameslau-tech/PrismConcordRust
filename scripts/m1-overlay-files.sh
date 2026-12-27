#!/bin/sh
# M1 覆盖式安装：把打完补丁的 luci-app-prism「脚本部分」覆盖到设备。
#
# 为什么可以覆盖而不装 apk：
#   我们的 6 个补丁只改 shell（prism-ctl / prism-run / init.d）、uci 默认值和两个前端 js，
#   完全不碰 src/prism-mem.c 编译出的二进制。所以覆盖这些文件即可验证 M1，
#   而且备份/回滚是秒级的。
#
# 不覆盖什么：
#   /etc/config/prism —— 那是用户配置，脚本只 uci set 两个新增选项。
#   /usr/libexec/prism/prism-mem —— 与本项目无关。
#
# 用法（设备上）：
#   scp -r luci-app-prism root@<router>:/tmp/prism-m1
#   ssh root@<router> 'sh /tmp/prism-m1/m1-overlay-files.sh /tmp/prism-m1'
#
# 回滚：脚本结尾会打印具体命令。

set -eu

SRC="${1:-/tmp/prism-m1}"
TS="$(date +%Y%m%d-%H%M%S)"
BAK="/tmp/prism-backup-$TS"

say() { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

[ -d "$SRC" ] || die "找不到源目录 $SRC"
[ -f "$SRC/root/usr/libexec/prism/prism-ctl" ] || die "$SRC 不像 luci-app-prism 源码树"

# 覆盖式安装只在设备**已装** luci-app-prism 时有意义；全新安装请用 apk。
[ -x /usr/libexec/prism/prism-ctl ] || die "设备上没有 luci-app-prism（缺 /usr/libexec/prism/prism-ctl）。
这台设备还没装过 prism，覆盖法无法补齐 menu.d/acl.d/rpcd/uci-defaults 等组件。
请改用 apk 安装：apk add --allow-untrusted luci-app-prism-*.apk"

# busybox 没有 install(1)，用 cp + chmod 代替
put() { cp -f "$1" "$2" && chmod "$3" "$2"; }

say "1/5 备份现有文件到 $BAK"
mkdir -p "$BAK"
for f in \
	/etc/init.d/prism \
	/usr/libexec/prism/prism-ctl \
	/usr/libexec/prism/prism-run \
	/www/luci-static/resources/view/prism/service.js \
	/www/luci-static/resources/view/prism/diag.js
do
	if [ -f "$f" ]; then
		mkdir -p "$BAK$(dirname "$f")"
		cp -p "$f" "$BAK$f"
		echo "  saved $f"
	else
		echo "  (skip, 不存在) $f"
	fi
done
cp -p /etc/config/prism "$BAK/etc-config-prism" 2>/dev/null || true

say "2/5 覆盖文件"
put "$SRC/root/etc/init.d/prism"            /etc/init.d/prism                0755
put "$SRC/root/usr/libexec/prism/prism-ctl" /usr/libexec/prism/prism-ctl     0755
put "$SRC/root/usr/libexec/prism/prism-run" /usr/libexec/prism/prism-run     0755
put "$SRC/htdocs/luci-static/resources/view/prism/service.js" \
	/www/luci-static/resources/view/prism/service.js                         0644
put "$SRC/htdocs/luci-static/resources/view/prism/diag.js" \
	/www/luci-static/resources/view/prism/diag.js                            0644
echo "  5 个文件已更新"

say "3/5 语法自检（不通过就自动回滚）"
if ! sh -n /etc/init.d/prism || ! sh -n /usr/libexec/prism/prism-ctl || ! sh -n /usr/libexec/prism/prism-run; then
	cp -p "$BAK/etc/init.d/prism" /etc/init.d/prism 2>/dev/null || true
	cp -p "$BAK/usr/libexec/prism/prism-ctl" /usr/libexec/prism/prism-ctl 2>/dev/null || true
	cp -p "$BAK/usr/libexec/prism/prism-run" /usr/libexec/prism/prism-run 2>/dev/null || true
	die "语法检查失败，已回滚脚本"
fi
echo "  sh -n 通过"

say "4/5 补齐 uci 选项（不覆盖你现有配置）"
uci -q get prism.config.concord_core_path >/dev/null 2>&1 || \
	uci set prism.config.concord_core_path='/etc/prism/core/concord'
uci -q get prism.config.concord_github_repo >/dev/null 2>&1 || \
	uci set prism.config.concord_github_repo=''
uci commit prism
echo "  concord_core_path=$(uci get prism.config.concord_core_path)"

say "5/5 重启服务"
/etc/init.d/prism restart || echo "  WARNING: prism 重启失败，查看 logread -e prism"
/etc/init.d/rpcd restart 2>/dev/null || true
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache 2>/dev/null || true
/etc/init.d/uhttpd restart 2>/dev/null || true

cat <<EOF

============================================================
完成。浏览器请强制刷新（Ctrl+F5），LuCI → 服务 → Prism
内核下拉应出现「Concord 内核（Rust / mihomo 兼容 YAML，最省内存）」。

验证：
  sh //tmp/prism-m1/device-check.sh

回滚：
  cp -a $BAK/etc/init.d/prism /etc/init.d/prism
  cp -a $BAK/usr/libexec/prism/prism-ctl /usr/libexec/prism/prism-ctl
  cp -a $BAK/usr/libexec/prism/prism-run /usr/libexec/prism/prism-run
  cp -a $BAK/www/luci-static/resources/view/prism/service.js /www/luci-static/resources/view/prism/service.js
  cp -a $BAK/www/luci-static/resources/view/prism/diag.js /www/luci-static/resources/view/prism/diag.js
  cp -a $BAK/etc-config-prism /etc/config/prism
  /etc/init.d/prism restart
============================================================
EOF