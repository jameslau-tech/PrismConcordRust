# PrismConcordRust

在 ZWRT（中兴 ZX279133 平台 OpenWrt）上，用 **Prism 的 LuCI 界面**驱动 **Concord（Rust/mihomo 兼容内核）**，
并给它接上 **中兴 SEC 硬件加密引擎**（`/dev/zx279133-sec`）的项目。

目标产物：一个比 mihomo-zte 更省内存、加密吞吐接近的软路由代理方案。

## 上游依赖

| 上游 | 用途 | 我们的关系 |
|---|---|---|
| [fxfall/ZWRT](https://github.com/fxfall/ZWRT/tree/next/package/fxfall/luci-app-prism) `package/fxfall/luci-app-prism` | 控制器 + LuCI 界面（双内核可插拔） | 打补丁，增加第三种内核 `concord` |
| [user-7392/nikki-concord](https://github.com/user-7392/nikki-concord) | Concord 的 OpenWrt 打包与构建经验 | 复用其 vendor 依赖集与交叉编译方式；补面板静态服务 |
| [v62p7w24s9-pixel/mihomo-zte](https://github.com/v62p7w24s9-pixel/mihomo-zte) | SEC 硬件加密的参考实现（Go，零 cgo） | 照抄其 ioctl/arena 设计，用 Rust 重写 |

前置事实（已核对源码，不是推测）：

- ZWRT 内核侧已具备：`/dev/zx279133-sec`（UAPI：`package/zte/zx-sec-ctl/src/zx279133_sec.h`）、
  `target/linux/zte/patches-7.3/257-crypto-zx279133-ipsec.patch`、`/sys/module/zx279133_ipsec/parameters`。
- prism 已经把 nft/TPROXY/TUN/NPU 调参做完，内核只负责「读配置 + 说 Clash API」。
- Concord CLI 是 `concord run -d <home> -c <file>`，**没有 `-v`/`version`**，**不托管 `external-ui`**——这两点是必须改的地方。

## 目录结构

```
PrismConcordRust/
├── .github/workflows/
│   ├── sec-ci.yml          CI：host 单测 + aarch64-musl 硬件路径类型检查
│   └── build-apk.yml       出 apk（SDK 编译）+ 覆盖式安装树 tar.gz
├── docs/                  设计与调研
│   ├── 可行性方案.md       三仓库契约对照、分档路线、8 处补丁、验证路径
│   ├── ADR-0001-地基决策.md 上游版本 pin、二进制来源、体积预算、许可合规
│   └── M0-M1-上机清单.md    设备侧逐步操作、判据、失败对照、回滚
├── prism/                 对 luci-app-prism 的改动
│   └── patches/           *.patch 与 series（0001-... 按顺序）
├── core/                  对 Concord 源码的改动
│   ├── upstream.lock      上游 commit / 资产 / sha256 的唯一真源
│   └── patches/
├── sec/                   Rust crate：SEC 硬件 AES-GCM（concord-sec）
│   └── src/
├── scripts/               上机与构建脚本
│   ├── m0-smoke.sh         设备侧：依赖/空间检查 → 装二进制 → 切内核 → 验证
│   ├── m1-apply-patches.sh 构建机：对 ZWRT 源码树打 6 个补丁
│   ├── m1-overlay-files.sh 设备侧：覆盖式安装（纯脚本包，秒级回滚，替代装 apk）
│   └── device-check.sh     设备侧：只读采集状态，判断 M0/M1 是否通过
└── dist/                  ipk / 二进制产物（不入库）
```

## 里程碑

| 编号 | 内容 | 判定标准 |
|---|---|---|
| **M0** | 手工用 Concord 二进制替换 prism 的 mihomo 槽位 | `:9090/version`、`/proxies` 有响应，设备能上网 |
| **M1** | prism 增加 `core_type=concord`（uci / init.d / prism-run / prism-ctl / service.js） | LuCI 切到 concord 后 `prism-ctl status` 正常、nft 与 ip rule 生效 |
| **M2** | 面板可用（上游 `external-ui` 已支持，只需软链 `ui` 进 concord home） | `http://<router>:9090/ui/` 能看到节点并切换 |
| **M3** | `concord-sec` 接入 `shadowsocks-crypto` | 开/关 `PRISM_NO_HW_SEC` 的吞吐与 CPU 有可复现差异，KAT 通过 |

## 已定的地基（ADR-0001）

| 项 | 结论 |
|---|---|
| 上游版本 | pin `fcd534e`（tag `v0.1.1+3`，2026-12-20），不跟 main |
| 起始二进制 | 官方 `concord-v0.1.1.3-aarch64-unknown-linux-musl`（sha256 `05bb3193…`，需 `libstdcpp`+`libgcc`，**无需 glibc**） |
| 正式二进制 | 自建静态裁剪版，目标 ≤ 15 MiB（`xtask dist` + musl-cross，musl 必带 `jemalloc`） |
| 部署方式 | 核心**不进固件**（官方产物 32.3 MiB > 48 MiB 的 kernel 槽位），走 prism 上传/下载或 `/tmp` |
| 许可证 | GPL-3.0：再分发须附 LICENSE 与源码获取方式，我们的补丁同样以 GPL-3.0 发布 |

## 关于产物格式（OpenWrt 25.12 用 apk）

| 东西 | 是不是 apk | 怎么上机 |
|---|---|---|
| concord 内核 | 不是，裸 ELF | `scp` 到 `/etc/prism/core/concord`（M0） |
| 本项目的 6 个 prism 补丁 | 纯脚本改动 | ① 覆盖文件，秒级回滚（`m1-overlay-files.sh`）② 装 apk（正式） |
| luci-app-prism | 是 | `apk add --allow-untrusted` |

apk 必须由 SDK 编译（Makefile 里有 `Build/Compile`，要编 `src/prism-mem.c`），
见 `.github/workflows/build-apk.yml`。

## 当前状态

- [x] 三仓库源码核对、接口契约梳理（见 `docs/可行性方案.md`）
- [x] 项目骨架
- [x] 地基：上游 commit 与二进制来源（见 `docs/ADR-0001-地基决策.md`、`core/upstream.lock`）
- [x] M1 的 prism 补丁已生成（`prism/patches/` 6 个，含诊断页原生支持；本地 `git apply` + `dash -n` + JS 括号校验通过，尚未上机）
- [x] M0/M1 上机材料（3 个脚本 + 清单）
- [x] CI workflow（`sec-ci.yml`，尚未首次运行）
- [ ] M0 冒烟（前置：设备有 `libstdc++.so.6` / `libgcc_s.so.1`）
- [ ] M1 上机验证（切内核后 `prism-ctl status` / nft / ip rule 正常）
- [ ] M2 面板（软链即可）
- [x] M3 的 `sec/` crate 骨架（UAPI 常量 + ioctl + AEAD 门面；**未编译验证**，本机无 Rust 工具链）
- [ ] M3 硬件路径（arena mmap + `ZxOp` 提交）

## 非目标

- 不 fork ZWRT 主仓库（走 overlay / 补丁方式接入其构建）。
- 不改 prism 的数据面逻辑（nft / TPROXY / NPU 保持原样）。
- 不做 kTLS 零拷贝（二期评估，收益高但需改 Concord transport 层）。