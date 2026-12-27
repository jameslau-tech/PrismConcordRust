//! AEAD 门面：硬件优先、软件兜底。
//!
//! 对外只暴露 [`AeadCipher`] 一个类型，调用方（未来是 `shadowsocks-crypto` 的
//! `AeadCipher` 构造点）无需关心底层是 SEC 还是 aws-lc。
//!
//! 与 mihomo-zte 的策略保持一致：
//! - 负载 < 128 B 直接走软件（省掉 ioctl + 自旋，实测交叉点在 64~128 B）；
//! - 硬件调用失败**静默回落**软件，绝不因此让连接失败；
//! - 连接关闭时显式释放会话槽（256 个，泄漏会耗尽）。

use std::io;
use std::sync::Arc;

use aead::generic_array::typenum::{U0, U12, U16};
use aead::generic_array::GenericArray;
use aead::{Aead, AeadCore, Nonce, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};

use crate::device::{Arena, Device};
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use crate::device::{AAD_OFF, DATA_OFF};
use crate::uapi;

/// 软件 AES-GCM 兜底实现。
pub enum SoftAead {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

impl SoftAead {
    pub fn new(key: &[u8]) -> aead::Result<Self> {
        match key.len() {
            16 => Aes128Gcm::new_from_slice(key).map(Self::Aes128).map_err(|_| aead::Error),
            32 => Aes256Gcm::new_from_slice(key).map(Self::Aes256).map_err(|_| aead::Error),
            // 192 位在实际订阅里几乎不出现；需要时补 Aes192Gcm 分支。
            _ => Err(aead::Error),
        }
    }

    pub fn encrypt(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> aead::Result<Vec<u8>> {
        if nonce.len() != uapi::NONCE_LEN {
            return Err(aead::Error);
        }
        let n = GenericArray::from_slice(nonce);
        match self {
            Self::Aes128(c) => c.encrypt(n, Payload { msg, aad }),
            Self::Aes256(c) => c.encrypt(n, Payload { msg, aad }),
        }
    }

    pub fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> aead::Result<Vec<u8>> {
        if nonce.len() != uapi::NONCE_LEN || ciphertext.len() < uapi::TAG_LEN {
            return Err(aead::Error);
        }
        let n = GenericArray::from_slice(nonce);
        match self {
            Self::Aes128(c) => c.decrypt(n, Payload { msg: ciphertext, aad }),
            Self::Aes256(c) => c.decrypt(n, Payload { msg: ciphertext, aad }),
        }
    }
}

/// 绑定一个硬件会话的 AEAD；Drop 时归还会话槽。
pub struct SecAead {
    dev: Arc<Device>,
    /// 硬件提交用的零拷贝 arena。非硬件目标上 `hw` 不会被编译，因此这里不会被读。
    #[cfg_attr(
        not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    arena: Arc<Arena>,
    sess_id: u32,
    soft: SoftAead,
    min_hw: usize,
}

impl SecAead {
    pub fn new(dev: Arc<Device>, arena: Arc<Arena>, key: &[u8], min_hw: usize) -> io::Result<Self> {
        let alg = uapi::alg_for_aes_gcm_key(key.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported AES-GCM key length")
        })?;
        let soft = SoftAead::new(key).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported AES-GCM key length")
        })?;
        let sess_id = dev.alloc_session(alg, key)?;
        Ok(Self { dev, arena, sess_id, soft, min_hw })
    }

    pub fn session_id(&self) -> u32 {
        self.sess_id
    }

    /// 硬件加解密：从 arena 取槽 → 填 `ZxOp` → `SUBMIT_BATCH(count=1)` → 读回结果。
    ///
    /// 任何一步失败都返回 `Err`，由 [`SecAead::encrypt_bytes`] / [`SecAead::decrypt_bytes`]
    /// 静默回落到软件实现——硬件不是正确性依赖。
    ///
    /// 与内核 ABI 对齐的细节（都是与 `zx-sec-ctl` 反汇编逐一核对过的）：
    /// - `payload_len` 是**明文**长度，密文长度为 `payload_len + tag_len`；
    /// - 输出原地写回 `data_off`，`dst_off = 0`、`flags = 0`；
    /// - 认证失败时 ioctl 返回 0，`op.status` 为 `-EBADMSG(-74)`。
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    fn hw(&self, nonce: &[u8], buf: &[u8], aad: &[u8], dir: u32) -> io::Result<Vec<u8>> {
        if nonce.len() != uapi::NONCE_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "nonce must be 12 bytes"));
        }
        if aad.len() > uapi::MAX_AAD_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "aad too long for arena slot"));
        }
        let plain_len = match dir {
            uapi::DIR_ENCRYPT => buf.len(),
            _ => buf
                .len()
                .checked_sub(uapi::TAG_LEN)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "short ciphertext"))?,
        };
        if plain_len > self.arena.max_payload() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "payload exceeds slot capacity"));
        }

        let slot = self
            .arena
            .acquire()
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "no free arena slot"))?;
        if !slot.write(AAD_OFF, aad) || !slot.write(DATA_OFF, buf) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "payload exceeds slot capacity"));
        }

        let mut iv = [0u8; 16];
        iv[..uapi::NONCE_LEN].copy_from_slice(nonce);
        let mut op = uapi::ZxOp {
            sess_id: self.sess_id,
            dir: dir as u8,
            tag_len: uapi::TAG_LEN as u8,
            aad_len: aad.len() as u16,
            data_off: slot.data_offset(),
            dst_off: 0,
            aad_off: slot.aad_offset(),
            payload_len: plain_len as u32,
            flags: 0,
            status: 0,
            iv,
            user_cookie: 0,
            reserved: 0,
        };
        self.arena.submit(&mut op)?;
        if op.status != 0 {
            return Err(io::Error::from_raw_os_error(-op.status));
        }

        let out_len = match dir {
            uapi::DIR_ENCRYPT => plain_len + uapi::TAG_LEN,
            _ => plain_len,
        };
        slot.read(DATA_OFF, out_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "arena read out of range"))
    }

    #[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
    fn hw(&self, _nonce: &[u8], _buf: &[u8], _aad: &[u8], _dir: u32) -> io::Result<Vec<u8>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SEC submit requires linux/aarch64 + feature=hardware",
        ))
    }

    pub fn encrypt_bytes(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> aead::Result<Vec<u8>> {
        if msg.len() < self.min_hw {
            return self.soft.encrypt(nonce, msg, aad);
        }
        match self.hw(nonce, msg, aad, uapi::DIR_ENCRYPT) {
            Ok(out) => Ok(out),
            Err(_) => self.soft.encrypt(nonce, msg, aad),
        }
    }

    pub fn decrypt_bytes(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> aead::Result<Vec<u8>> {
        if ciphertext.len() < self.min_hw + uapi::TAG_LEN {
            return self.soft.decrypt(nonce, ciphertext, aad);
        }
        match self.hw(nonce, ciphertext, aad, uapi::DIR_DECRYPT) {
            Ok(out) => Ok(out),
            Err(_) => self.soft.decrypt(nonce, ciphertext, aad),
        }
    }
}

impl Drop for SecAead {
    fn drop(&mut self) {
        self.dev.free_session(self.sess_id);
    }
}

/// 统一门面：调用方拿到的永远是它。
pub enum AeadCipher {
    Hw(SecAead),
    Soft(SoftAead),
}

impl AeadCipher {
    /// 优先硬件；环境变量关闭、设备不可用或 arena 建不起来时返回软件实现。
    pub fn new(key: &[u8]) -> aead::Result<Self> {
        let soft = SoftAead::new(key)?;
        if crate::hw_enabled() {
            if let Some(arena) = crate::global_arena() {
                if let Ok(hw) = SecAead::new(arena.device(), arena.clone(), key, uapi::MIN_HW_BYTES) {
                    return Ok(Self::Hw(hw));
                }
            }
        }
        Ok(Self::Soft(soft))
    }

    pub fn is_hardware(&self) -> bool {
        matches!(self, Self::Hw(_))
    }

    pub fn encrypt_bytes(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> aead::Result<Vec<u8>> {
        match self {
            Self::Hw(h) => h.encrypt_bytes(nonce, msg, aad),
            Self::Soft(s) => s.encrypt(nonce, msg, aad),
        }
    }

    pub fn decrypt_bytes(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> aead::Result<Vec<u8>> {
        match self {
            Self::Hw(h) => h.decrypt_bytes(nonce, ciphertext, aad),
            Self::Soft(s) => s.decrypt(nonce, ciphertext, aad),
        }
    }
}

impl AeadCore for AeadCipher {
    type NonceSize = U12;
    type TagSize = U16;
    type CiphertextOverhead = U0;
}

impl Aead for AeadCipher {
    fn encrypt<'msg, 'aad>(
        &self,
        nonce: &Nonce<Self>,
        plaintext: impl Into<Payload<'msg, 'aad>>,
    ) -> aead::Result<Vec<u8>> {
        let p = plaintext.into();
        self.encrypt_bytes(nonce.as_slice(), p.msg, p.aad)
    }

    fn decrypt<'msg, 'aad>(
        &self,
        nonce: &Nonce<Self>,
        ciphertext: impl Into<Payload<'msg, 'aad>>,
    ) -> aead::Result<Vec<u8>> {
        let p = ciphertext.into();
        self.decrypt_bytes(nonce.as_slice(), p.msg, p.aad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key32() -> [u8; 32] {
        [0x42u8; 32]
    }

    #[test]
    fn soft_roundtrip() {
        let a = SoftAead::new(&key32()).unwrap();
        let nonce = [7u8; 12];
        let ct = a.encrypt(&nonce, b"hello sec", b"aad").unwrap();
        assert_ne!(&ct[..6], b"hello ");
        let pt = a.decrypt(&nonce, &ct, b"aad").unwrap();
        assert_eq!(pt, b"hello sec");
    }

    /// 在没有硬件的机器上（CI / 开发机），门面必须静默退回软件且行为正确。
    #[test]
    fn facade_falls_back_to_software() {
        let c = AeadCipher::new(&key32()).unwrap();
        assert!(!c.is_hardware());
        let nonce = [1u8; 12];
        let ct = c.encrypt_bytes(&nonce, b"payload-block-4096", b"").unwrap();
        let pt = c.decrypt_bytes(&nonce, &ct, b"").unwrap();
        assert_eq!(pt, b"payload-block-4096");
    }

    #[test]
    fn rejects_bad_key_length() {
        assert!(SoftAead::new(&[0u8; 20]).is_err());
        assert!(AeadCipher::new(&[0u8; 20]).is_err());
    }

    #[test]
    fn tag_is_16_bytes() {
        let c = AeadCipher::new(&key32()).unwrap();
        let nonce = [3u8; 12];
        let ct = c.encrypt_bytes(&nonce, b"1234567890", b"").unwrap();
        assert_eq!(ct.len(), 10 + uapi::TAG_LEN);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let c = AeadCipher::new(&key32()).unwrap();
        let nonce = [9u8; 12];
        let mut ct = c.encrypt_bytes(&nonce, b"secret", b"").unwrap();
        ct[0] ^= 0xff;
        assert!(c.decrypt_bytes(&nonce, &ct, b"").is_err());
    }
}