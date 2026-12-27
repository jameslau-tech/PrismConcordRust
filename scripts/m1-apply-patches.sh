#!/bin/sh
# M1：把 6 个补丁打进 ZWRT 源码树（在宿主机/构建机上跑，不是在路由器上）。
#
# 用法：
#   sh PrismConcordRust/scripts/m1-apply-patches.sh /path/to/ZWRT
#
# 打完补丁后的构建（二选一）：
#   make package/fxfall/luci-app-prism/compile V=s          # 只编 LuCI 包
#   make -j$(nproc)                                          # 整机固件

set -eu

TOP="${1:-.}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PATCHDIR="$HERE/../prism/patches"
PKGDIR="$TOP/package/fxfall/luci-app-prism"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ -d "$PKGDIR" ] || die "$PKGDIR 不存在；请在 ZWRT 源码树根目录执行，或把路径作为第一个参数传入"
[ -d "$PATCHDIR" ] || die "找不到补丁目录 $PATCHDIR"

# 记录基线，方便回滚
BASE_REL="$(sed -n 's/^PKG_RELEASE:=//p' "$PKGDIR/Makefile" | head -1)"
echo "基线包版本：$(sed -n 's/^PKG_VERSION:=//p' "$PKGDIR/Makefile" | head -1)-r$BASE_REL"
case "$BASE_REL" in
	26) ;;
	*) echo "WARNING: 本组补丁基于 PKG_RELEASE=26 生成，当前是 $BASE_REL，可能出现上下文冲突" ;;
esac

# 干跑一遍，全部通过才真正打
for p in "$PATCHDIR"/0*.patch; do
	git -C "$TOP" apply --check --directory=package/fxfall/luci-app-prism "$p" 2>/dev/null || {
		echo "---"
		git -C "$TOP" apply --check --directory=package/fxfall/luci-app-prism "$p"
		die "$(basename "$p") 无法应用（上下文已变），请先 git checkout 该目录再试"
	}
done
echo "全部补丁 apply --check 通过"

for p in "$PATCHDIR"/0*.patch; do
	echo "==> $(basename "$p")"
	git -C "$TOP" apply --directory=package/fxfall/luci-app-prism "$p"
done

echo
echo "完成。改动文件："
git -C "$TOP" -c core.quotepath=false status --short -- package/fxfall/luci-app-prism
echo
echo "下一步：make package/fxfall/luci-app-prism/compile V=s"
echo "回滚：git -C $TOP checkout -- package/fxfall/luci-app-prism"