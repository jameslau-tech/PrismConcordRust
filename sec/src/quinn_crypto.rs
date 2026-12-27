//! QUIC 载荷 AEAD 适配层（PoC）：把 quinn-proto 的 `PacketKey` 语义映射到 SEC。
//!
//! QUIC 的载荷保护规则（RFC 9001 §5.3）：
//! 1. `nonce = iv XOR packet_number`，packet_number 按 12 字节大端写入后异或（只影响低 8 字节）；
//! 2. `AAD = 明文 QUIC 头`（含 pn 字段本身）；
//! 3. 密文 = 明文 ‖ 16 字节 tag，且是**原地**写回载荷区。
//!
//! 本模块只做载荷保护，**不含头部保护**（AES-ECB over 16 B sample）；
//! 头部保护在 QUIC 里是独立的一次 ECB，后续可用同样的 SEC 通道实现。
//!
//! 之所以单独抽这一层：quinn-proto 的加密后端是可插拔 trait
//! （`crypto::PacketKey`），将来只需把 `SecQuicKey` 包成一个
//! `impl PacketKey`，不需要改 quinn 的收发逻辑。

use std::io;

use crate::aead_impl::AeadCipher;
use crate::uapi;

/// 绑定一组 QUIC 载荷密钥（key + iv）的 AEAD。
///
/// 在真机上底层是 SEC；在开发机/CI 上是软件兜底（用于对拍 nonce 与原地语义）。
pub struct SecQuicKey {
    cipher: AeadCipher,
    iv: [u8; uapi::NONCE_LEN],
}

/// 按 RFC 9001 计算一个包的 nonce：`iv XOR pn_be12`。
pub fn nonce_for(iv: &[u8; uapi::NONCE_LEN], pn: u64) -> [u8; uapi::NONCE_LEN] {
    let mut n = *iv;
    let be = pn.to_be_bytes(); // 8 字节
    for i in 0..8 {
        n[uapi::NONCE_LEN - 8 + i] ^= be[i];
    }
    n
}

impl SecQuicKey {
    /// `key` 为 AES-128-GCM(16) 或 AES-256-GCM(32) 密钥；`iv` 为 12 字节静态 IV。
    pub fn new(key: &[u8], iv: [u8; uapi::NONCE_LEN]) -> io::Result<Self> {
        let cipher = AeadCipher::new(key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad QUIC key"))?;
        Ok(Self { cipher, iv })
    }

    pub fn is_hardware(&self) -> bool {
        self.cipher.is_hardware()
    }

    pub fn iv(&self) -> [u8; uapi::NONCE_LEN] {
        self.iv
    }

    /// 原地加密：`buf[..header_len]` 是 AAD，`buf[header_len..]` 是明文；
    /// 返回时明文被替换为「密文 ‖ tag」，长度增加 16 字节。
    pub fn encrypt_in_place(&self, pn: u64, buf: &mut Vec<u8>, header_len: usize) -> io::Result<()> {
        if header_len > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "header_len out of range"));
        }
        let nonce = nonce_for(&self.iv, pn);
        let (aad, payload) = buf.split_at(header_len);
        let ct = self
            .cipher
            .encrypt_bytes(&nonce, payload, aad)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "quic encrypt failed"))?;
        buf.truncate(header_len);
        buf.extend_from_slice(&ct);
        Ok(())
    }

    /// 原地解密：`buf[..header_len]` 是 AAD，`buf[header_len..]` 是「密文 ‖ tag」；
    /// 返回时载荷被还原为明文，长度减少 16 字节。
    pub fn decrypt_in_place(&self, pn: u64, buf: &mut Vec<u8>, header_len: usize) -> io::Result<()> {
        if header_len >= buf.len() || buf.len() - header_len < uapi::TAG_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "packet too short"));
        }
        let nonce = nonce_for(&self.iv, pn);
        let (aad, payload) = buf.split_at(header_len);
        let pt = self
            .cipher
            .decrypt_bytes(&nonce, payload, aad)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "quic decrypt failed"))?;
        buf.truncate(header_len);
        buf.extend_from_slice(&pt);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead_impl::SoftAead;

    fn iv() -> [u8; uapi::NONCE_LEN] {
        [0x0fu8; uapi::NONCE_LEN]
    }

    /// nonce 必须等于 iv 与 pn 大端的最低 8 字节异或。
    #[test]
    fn nonce_xor_rule() {
        let iv = [0u8; uapi::NONCE_LEN];
        assert_eq!(nonce_for(&iv, 0), [0u8; uapi::NONCE_LEN]);

        let n = nonce_for(&iv, 0x0102_0304_0506_0708);
        let mut want = [0u8; uapi::NONCE_LEN];
        want[4..].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(n, want);

        // 高 4 字节不受 pn 影响
        let iv2 = [0xAAu8; uapi::NONCE_LEN];
        let n2 = nonce_for(&iv2, 1);
        assert_eq!(&n2[..4], &iv2[..4]);
        assert_eq!(n2[11], iv2[11] ^ 1);
    }

    /// 原地加密结果必须与软件 AEAD（同样的 nonce/AAD）逐字节一致，且保留头部。
    #[test]
    fn in_place_matches_software() {
        for key_len in [16usize, 32] {
            let key = vec![0x5Au8; key_len];
            let qk = SecQuicKey::new(&key, iv()).expect("SecQuicKey");
            let soft = SoftAead::new(&key).expect("SoftAead");

            for (hdr, payload, pn) in [
                (5usize, 1200usize, 0u64),
                (8, 1, 1),
                (12, 1400, u64::MAX),
                (3, 64, 0x0102_0304),
            ] {
                let mut buf = vec![0xC3u8; hdr + payload];
                let header_before = buf[..hdr].to_vec();
                qk.encrypt_in_place(pn, &mut buf, hdr).expect("enc in place");

                assert_eq!(buf.len(), hdr + payload + uapi::TAG_LEN);
                assert_eq!(&buf[..hdr], &header_before[..], "头部必须原样保留");

                let nonce = nonce_for(&qk.iv(), pn);
                let want = soft
                    .encrypt(&nonce, &vec![0xC3u8; payload], &header_before)
                    .expect("soft enc");
                assert_eq!(&buf[hdr..], &want[..], "载荷密文必须与软件一致");

                qk.decrypt_in_place(pn, &mut buf, hdr).expect("dec in place");
                assert_eq!(buf.len(), hdr + payload);
                assert_eq!(&buf[..hdr], &header_before[..]);
                assert!(buf[hdr..].iter().all(|&b| b == 0xC3));
            }
        }
    }

    #[test]
    fn tampered_packet_rejected() {
        let key = [0x11u8; 16];
        let qk = SecQuicKey::new(&key, iv()).expect("SecQuicKey");
        let mut buf = vec![0u8; 4 + 1200];
        qk.encrypt_in_place(7, &mut buf, 4).expect("enc");
        let last = buf.len() - 1;
        buf[last] ^= 0x01;
        assert!(qk.decrypt_in_place(7, &mut buf, 4).is_err());
    }

    #[test]
    fn wrong_packet_number_fails() {
        let key = [0x22u8; 16];
        let qk = SecQuicKey::new(&key, iv()).expect("SecQuicKey");
        let mut buf = vec![0x7Eu8; 2 + 100];
        qk.encrypt_in_place(1, &mut buf, 2).expect("enc");
        assert!(qk.decrypt_in_place(2, &mut buf, 2).is_err());
    }

    #[test]
    fn rejects_bad_key_or_short_packet() {
        assert!(SecQuicKey::new(&[0u8; 20], iv()).is_err());
        let qk = SecQuicKey::new(&[0u8; 16], iv()).expect("SecQuicKey");
        let mut tiny = vec![0u8; 4];
        assert!(qk.decrypt_in_place(0, &mut tiny, 4).is_err());
        assert!(qk.encrypt_in_place(0, &mut tiny, 9).is_err());
    }
}