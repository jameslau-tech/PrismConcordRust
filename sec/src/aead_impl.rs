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

use crate::device::Device;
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
    sess_id: u32,
    soft: SoftAead,
    min_hw: usize,
}

impl SecAead {
    pub fn new(dev: Arc<Device>, key: &[u8], min_hw: usize) -> io::Result<Self> {
        let alg = uapi::alg_for_aes_gcm_key(key.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported AES-GCM key length")
        })?;
        let soft = SoftAead::new(key).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported AES-GCM key length")
        })?;
        let sess_id = dev.alloc_session(alg, key)?;
        Ok(Self { dev, sess_id, soft, min_hw })
    }

    pub fn session_id(&self) -> u32 {
        self.sess_id
    }

    /// 硬件加解密。骨架阶段固定返回 Unsupported，因此调用方总是回落到软件。
    fn hw(&self, _nonce: &[u8], _msg: &[u8], _aad: &[u8], _dir: u32) -> io::Result<Vec<u8>> {
        // TODO(M3)：
        //   1. 从 Arena 取一个空槽（按 slot_size 步进），把 msg / aad 拷进去；
        //   2. 填 ZxOp { sess_id, dir, tag_len: 16, aad_len, data_off, aad_off,
        //               payload_len, iv }；
        //   3. 单包用 IOC_SUBMIT_ONE，凑批用 IOC_SUBMIT_BATCH（最多 64 个 op）；
        //   4. 读回 op.status，成功则拷出结果并归还槽；失败返回 Err 交给上层回退。
        Err(io::Error::new(io::ErrorKind::Unsupported, "SEC submit not implemented (M3)"))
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
    /// 优先硬件；环境变量关闭、设备不可用或 hw_ready=false 时返回软件实现。
    pub fn new(key: &[u8]) -> aead::Result<Self> {
        let soft = SoftAead::new(key)?;
        if crate::hw_enabled() {
            if let Some(dev) = crate::global_device() {
                if dev.hw_ready() {
                    if let Ok(hw) = SecAead::new(dev, key, uapi::MIN_HW_BYTES) {
                        return Ok(Self::Hw(hw));
                    }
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