//! `concord-sec`：ZTE ZX279133 / ZX279132 BTTL SEC 硬件 AES-GCM 的 Rust 绑定。
//!
//! # 状态
//!
//! 这是**骨架**（M3 之前）。已完成：
//! - [x] UAPI 常量、`#[repr(C)]` 结构体与编译期尺寸断言
//! - [x] `/dev/zx279133-sec` 打开、GET_INFO、会话申请/释放、arena 初始化
//! - [x] AEAD 门面：硬件优先、软件兜底、<128 B 走软件、环境变量关闭
//!
//! 未完成：
//! - [ ] 零拷贝 arena 的 mmap 与槽位管理（`device::Arena::new`）
//! - [ ] `ZxOp` 填充与 `IOC_SUBMIT_ONE / IOC_SUBMIT_BATCH` 提交（`SecAead::hw`）
//! - [ ] 接入 Concord：`[patch.crates-io] shadowsocks-crypto`
//!
//! 因此 `Device::hw_ready()` 目前恒为 `false`，[`AeadCipher::new`] 永远返回软件实现——
//! 行为正确，只是还没有硬件加速。
//!
//! # 与 mihomo-zte 的对应关系
//!
//! | Go (`go-zx279133-sec`) | 本 crate |
//! |---|---|
//! | `NewAESGCM(key)` | [`AeadCipher::new`] |
//! | `RecommendedArenaSize` | [`recommended_arena_size`] |
//! | `RecommendedMinHWBytes` | [`uapi::MIN_HW_BYTES`] |
//! | `DisabledByEnv` | [`disabled_by_env`] |

pub mod aead_impl;
pub mod device;
pub mod uapi;

pub use aead_impl::{AeadCipher, SecAead, SoftAead};
pub use device::{Arena, Device};

use std::sync::{Arc, OnceLock};

/// `PRISM_NO_HW_SEC` / `MIHOMO_NO_HW_SEC` / `SINGBOX_NO_HW_SEC` 任一为真即关闭硬件。
///
/// 沿用 prism 已有的变量名（`init.d/prism` 在 `npu_offload=0` 时会导出
/// `PRISM_NO_HW_SEC=1`），这样前端一个开关就能同时管住三个内核。
pub fn disabled_by_env() -> bool {
    fn truthy(name: &str) -> bool {
        match std::env::var(name) {
            Ok(v) => {
                let v = v.trim().to_ascii_lowercase();
                v == "1" || v == "true" || v == "yes"
            }
            Err(_) => false,
        }
    }
    truthy("PRISM_NO_HW_SEC") || truthy("MIHOMO_NO_HW_SEC") || truthy("SINGBOX_NO_HW_SEC")
}

pub fn hw_enabled() -> bool {
    !disabled_by_env()
}

static DEVICE: OnceLock<Option<Arc<Device>>> = OnceLock::new();

/// 进程级单例：第一次调用时尝试打开设备，失败则永久缓存 `None`。
pub fn global_device() -> Option<Arc<Device>> {
    DEVICE.get_or_init(|| Device::open().ok().map(Arc::new)).clone()
}

/// `/proc/meminfo` 的 `MemTotal`（KiB）；非 Linux 返回 0。
#[cfg(target_os = "linux")]
pub fn mem_total_kib() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[cfg(not(target_os = "linux"))]
pub fn mem_total_kib() -> u64 {
    0
}

/// 低于 384 MiB 的机型（如 F7005MV3）用 512 KiB arena，其余用 2 MiB。
///
/// 与 Go 版 `RecommendedArenaSize` 一致；上限受 [`uapi::MAX_ARENA_SIZE`] 约束。
pub fn recommended_arena_size(mem_total_kib: u64) -> u32 {
    const LOW_MEM_THRESHOLD_KIB: u64 = 384 * 1024;
    const LOW_MEM_ARENA: u32 = 512 * 1024;
    const DEFAULT_ARENA: u32 = 2 * 1024 * 1024;

    if mem_total_kib > 0 && mem_total_kib < LOW_MEM_THRESHOLD_KIB {
        LOW_MEM_ARENA
    } else {
        DEFAULT_ARENA
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_size_tiers() {
        assert_eq!(recommended_arena_size(256 * 1024), 512 * 1024);
        assert_eq!(recommended_arena_size(384 * 1024), 2 * 1024 * 1024);
        assert_eq!(recommended_arena_size(0), 2 * 1024 * 1024);
        assert!(recommended_arena_size(0) <= uapi::MAX_ARENA_SIZE);
    }

    #[test]
    fn device_absent_is_not_fatal() {
        // 开发机 / CI 上没有 /dev/zx279133-sec，必须优雅返回 None。
        let _ = global_device();
    }
}