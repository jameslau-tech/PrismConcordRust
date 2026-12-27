//! `/dev/zx279133-sec` 句柄、会话槽与（待实现的）零拷贝 arena。
//!
//! 真实实现只在 `aarch64-linux + feature=hardware` 下编译；其余情况走 stub，
//! 保证骨架在任何平台都能 `cargo check` / `cargo test`。

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
pub use real::{Arena, Device};

#[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
pub use stub::{Arena, Device};

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
mod real {
    use crate::uapi;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::sync::Arc;

    /// 一个打开的设备句柄。内部持有一个硬件队列的绑定。
    pub struct Device {
        fd: OwnedFd,
        info: uapi::ZxSecInfo,
    }

    unsafe fn ioctl_mut<T>(fd: i32, req: u64, arg: &mut T) -> io::Result<()> {
        // musl/aarch64 上 libc::ioctl 的第二参数是 c_int（libc::Ioctl），不是 c_ulong。
        // ioctl 号本身只有 32 位宽，`as c_int` 只截掉恒为 0 的高位，位模式不变
        // （`_IOC_READ` 产生的 0x8000_0000 在 i32 里是负数，但内核按 unsigned 解析，语义一致）。
        // SAFETY: 调用方保证 `arg` 指向与 `req` 编码相匹配的可写结构体。
        let rc = unsafe { libc::ioctl(fd, req as libc::c_int, arg as *mut T) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    impl Device {
        /// 打开设备并读取队列能力（`ZX_SEC_IOC_GET_INFO`）。
        pub fn open() -> io::Result<Self> {
            let file = File::options().read(true).write(true).open(uapi::DEV_PATH)?;
            // SAFETY: 由 File 交出的 fd 立即转为 OwnedFd 独占管理，不会二次关闭。
            let fd = unsafe { OwnedFd::from_raw_fd(file.into_raw_fd()) };

            let mut info = uapi::ZxSecInfo::default();
            // SAFETY: IOC_GET_INFO 的 size 由 size_of::<ZxSecInfo>() 编码，已用 const 断言固定。
            unsafe { ioctl_mut(fd.as_raw_fd(), uapi::IOC_GET_INFO, &mut info)? };

            if info.abi_version != uapi::ABI_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("zx279133-sec ABI {} != 1", info.abi_version),
                ));
            }
            Ok(Self { fd, info })
        }

        pub fn info(&self) -> &uapi::ZxSecInfo {
            &self.info
        }

        /// 预分配写合并 arena（`ZX_SEC_IOC_INIT_ARENA`），返回实际分配字节数。
        pub fn init_arena(&self, requested: u32) -> io::Result<u32> {
            let mut req = uapi::ZxArenaReq { size: requested, flags: 0 };
            // SAFETY: 结构体尺寸与 ioctl 编码一致。
            unsafe { ioctl_mut(self.fd.as_raw_fd(), uapi::IOC_INIT_ARENA, &mut req)? };
            Ok(req.size)
        }

        /// 申请一个硬件常驻会话（密钥留在硬件内，用户态不再持有明文密钥）。
        pub fn alloc_session(&self, alg: u32, key: &[u8]) -> io::Result<u32> {
            if key.len() > uapi::MAX_KEY_SIZE {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "key too long"));
            }
            let mut req = uapi::ZxSessReq { alg, key_len: key.len() as u32, ..Default::default() };
            req.key[..key.len()].copy_from_slice(key);
            // SAFETY: 同上；req 在调用期间独占可变借用。
            unsafe { ioctl_mut(self.fd.as_raw_fd(), uapi::IOC_ALLOC_SESS, &mut req)? };
            Ok(req.sess_id)
            // req 在离开作用域时由 Drop 清零 key。
        }

        /// 释放会话槽。必须在连接关闭时调用，否则 256 个槽位会耗尽。
        pub fn free_session(&self, sess_id: u32) {
            let mut id = sess_id;
            // SAFETY: IOC_FREE_SESS 只读一个 u32。
            let _ = unsafe { ioctl_mut(self.fd.as_raw_fd(), uapi::IOC_FREE_SESS, &mut id) };
        }

        pub fn as_raw_fd(&self) -> i32 {
            self.fd.as_raw_fd()
        }

        /// 骨架阶段返回 false：arena/submit 尚未实现，构造方会据此回退软件实现。
        pub fn hw_ready(&self) -> bool {
            false
        }
    }

    /// 零拷贝 arena（每个 fd 一块写合并 mmap，按 `slot_size` 切槽）。
    ///
    /// 实现步骤（与 `go-zx279133-sec` 的 arena 对应）：
    /// 1. `init_arena(size)` 让内核确定几何；
    /// 2. `mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0)`；
    /// 3. 每个槽 `slot_size` 字节，`ZxOp.data_off / dst_off / aad_off` 用槽内偏移；
    /// 4. 批量提交时把多个 `ZxOp` 排成数组，一次 `IOC_SUBMIT_BATCH`。
    pub struct Arena {
        _dev: Arc<Device>,
        _base: core::ptr::NonNull<u8>,
        _len: usize,
    }

    impl Arena {
        pub fn new(_dev: Arc<Device>, _size: u32) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "arena: mmap/slot management not implemented yet (M3)",
            ))
        }
    }
}

#[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
mod stub {
    use crate::uapi;
    use std::io;
    use std::sync::Arc;

    pub struct Device {
        _unsupported: (),
    }

    impl Device {
        pub fn open() -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SEC hardware offload requires linux/aarch64 with the zx279133-sec driver",
            ))
        }

        pub fn info(&self) -> &uapi::ZxSecInfo {
            unreachable!("Device::open always fails on this target")
        }

        pub fn init_arena(&self, _requested: u32) -> io::Result<u32> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no SEC device"))
        }

        pub fn alloc_session(&self, _alg: u32, _key: &[u8]) -> io::Result<u32> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no SEC device"))
        }

        pub fn free_session(&self, _sess_id: u32) {}

        pub fn hw_ready(&self) -> bool {
            false
        }
    }

    pub struct Arena {
        _dev: Arc<Device>,
    }

    impl Arena {
        pub fn new(_dev: Arc<Device>, _size: u32) -> io::Result<Self> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no SEC device"))
        }
    }
}