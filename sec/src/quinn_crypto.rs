//! QUIC 载荷与头部保护（PoC）：把 quinn-proto 的 `PacketKey` / `HeaderKey` 语义映射到本机。
//!
//! 载荷保护（RFC 9001 §5.3）：
//! 1. `nonce = iv XOR packet_number`，packet_number 按 12 字节大端写入后异或（只影响低 8 字节）；
//! 2. `AAD = 明文 QUIC 头`（含 pn 字段本身）；
//! 3. 密文 = 明文 ‖ 16 字节 tag，且是**原地**写回载荷区。
//!
//! 头部保护（RFC 9001 §5.4）：
//! 1. 取 `sample` = 包内 `pn_offset + 4` 起 16 字节；
//! 2. `mask = AES-ECB(hp_key, sample)`；
//! 3. 长头首字节 `^= mask[0] & 0x0f`，短头 `^= mask[0] & 0x1f`；
//! 4. pn 各字节 `^= mask[1+i]`。
//!
//! 头部保护这里**走软件 AES 单块**：每包只加密 16 字节（约等于 1200 B 载荷 AEAD 的 1/75），
//! 交给 SEC 反而要一次 ioctl + 拷贝，收益为负。等实测显示它成为热点再换。

use std::io;

use aes::cipher::{BlockEncrypt, KeyInit};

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

/// 头部保护密钥（AES-ECB 单块）。与载荷密钥相互独立。
pub struct SecQuicHeaderKey {
    kind: HpKind,
}

enum HpKind {
    Aes128(aes::Aes128),
    Aes256(aes::Aes256),
}

/// 长头首字节保留低 4 位，短头保留低 5 位（RFC 9001 §5.4.1）。
const LONG_HDR_BITS: u8 = 0x0f;
const SHORT_HDR_BITS: u8 = 0x1f;

impl SecQuicHeaderKey {
    pub fn new(key: &[u8]) -> io::Result<Self> {
        let kind = match key.len() {
            16 => HpKind::Aes128(aes::Aes128::new_from_slice(key).map_err(|_| bad_key())?),
            32 => HpKind::Aes256(aes::Aes256::new_from_slice(key).map_err(|_| bad_key())?),
            _ => return Err(bad_key()),
        };
        Ok(Self { kind })
    }

    /// `mask = AES-ECB(hp_key, sample)`，sample 取前 16 字节。
    pub fn mask(&self, sample: &[u8]) -> io::Result<[u8; 16]> {
        if sample.len() < 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "sample shorter than 16"));
        }
        let mut block = *<&aes::Block>::try_from(&sample[..16])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad sample"))?;
        match &self.kind {
            HpKind::Aes128(c) => c.encrypt_block(&mut block),
            HpKind::Aes256(c) => c.encrypt_block(&mut block),
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&block);
        Ok(out)
    }

    /// 发送侧：先算 mask，再掩首字节与 pn（pn_len 由发送方自己知道）。
    pub fn protect(
        &self,
        packet: &mut [u8],
        pn_offset: usize,
        pn_len: usize,
        long_header: bool,
    ) -> io::Result<()> {
        if pn_len == 0 || pn_len > 4 || pn_offset + pn_len > packet.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad pn range"));
        }
        let m = self.mask_at(packet, pn_offset)?;
        let bits = if long_header { LONG_HDR_BITS } else { SHORT_HDR_BITS };
        packet[0] ^= m[0] & bits;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= m[1 + i];
        }
        Ok(())
    }

    /// 接收侧：先恢复首字节，再读出 pn_len，最后恢复 pn 字节；返回 pn_len。
    pub fn unprotect(
        &self,
        packet: &mut [u8],
        pn_offset: usize,
        long_header: bool,
    ) -> io::Result<usize> {
        let m = self.mask_at(packet, pn_offset)?;
        let bits = if long_header { LONG_HDR_BITS } else { SHORT_HDR_BITS };
        packet[0] ^= m[0] & bits;
        let pn_len = (packet[0] & 0x03) as usize + 1;
        if pn_offset + pn_len > packet.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "pn beyond packet"));
        }
        for i in 0..pn_len {
            packet[pn_offset + i] ^= m[1 + i];
        }
        Ok(pn_len)
    }

    /// sample 固定从 `pn_offset + 4` 开始，与 pn_len 无关。
    fn mask_at(&self, packet: &[u8], pn_offset: usize) -> io::Result<[u8; 16]> {
        let off = pn_offset + 4;
        if packet.len() < off + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet too short for header-protection sample",
            ));
        }
        self.mask(&packet[off..off + 16])
    }
}

fn bad_key() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "QUIC hp key must be 16 or 32 bytes")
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

    /// FIPS-197 已知答案测试：确认 mask 就是标准 AES-ECB 单块。
    #[test]
    fn hp_mask_matches_aes_ecb_kat() {
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];

        let k128: Vec<u8> = (0u8..16).collect();
        let c128 = SecQuicHeaderKey::new(&k128).expect("hp128").mask(&pt).expect("mask");
        assert_eq!(
            c128,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );

        let k256: Vec<u8> = (0u8..32).collect();
        let c256 = SecQuicHeaderKey::new(&k256).expect("hp256").mask(&pt).expect("mask");
        assert_eq!(
            c256,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
    }

    /// 发送/接收对称：unprotect 能还原原始首字节与 pn，并读回 pn_len。
    #[test]
    fn hp_roundtrip_short_and_long() {
        let hp = SecQuicHeaderKey::new(&[0x44u8; 16]).expect("hp");

        for &(long_header, pn_len, hdr_len, total) in
            &[(false, 1usize, 5usize, 1200usize), (false, 2, 6, 64), (true, 4, 18, 1400)]
        {
            let mut buf: Vec<u8> = (0..total).map(|i| (i * 37 % 251) as u8).collect();
            // 让首字节的低两位等于 pn_len-1，符合 QUIC 编码
            buf[0] = (buf[0] & !0x03) | ((pn_len as u8 - 1) & 0x03);
            let original = buf.clone();

            let pn_offset = hdr_len - pn_len;
            hp.protect(&mut buf, pn_offset, pn_len, long_header).expect("protect");
            assert_ne!(&buf[..hdr_len], &original[..hdr_len], "头部必须被掩码改写");

            let got_len = hp.unprotect(&mut buf, pn_offset, long_header).expect("unprotect");
            assert_eq!(got_len, pn_len, "应读回同样的 pn_len");
            assert_eq!(buf, original, "unprotect 必须完全还原");
        }
    }

    /// 长头/短头掩码位不同：只有低 4 位（长）或低 5 位（短）被改。
    #[test]
    fn hp_respects_header_form_bits() {
        let hp = SecQuicHeaderKey::new(&[0x11u8; 16]).expect("hp");
        for &(long_header, bits) in &[(true, LONG_HDR_BITS), (false, SHORT_HDR_BITS)] {
            let mut buf = vec![0xA5u8; 64];
            let first_before = buf[0];
            // sample 取自 pn_offset(4) + 4 起的 16 字节，必须先按真实样本算 mask
            let mask = hp.mask(&buf[8..24]).expect("mask");
            hp.protect(&mut buf, 4, 2, long_header).expect("protect");
            let expect_first = first_before ^ (mask[0] & bits);
            assert_eq!(buf[0], expect_first);
        }
    }

    #[test]
    fn hp_rejects_bad_inputs() {
        assert!(SecQuicHeaderKey::new(&[0u8; 24]).is_err());
        let hp = SecQuicHeaderKey::new(&[0u8; 16]).expect("hp");
        assert!(hp.mask(&[0u8; 15]).is_err());
        // 包头太短，取不到 sample
        let mut tiny = vec![0u8; 19];
        assert!(hp.protect(&mut tiny, 5, 1, false).is_err());
        // pn_len 非法
        let mut ok = vec![0u8; 64];
        assert!(hp.protect(&mut ok, 4, 5, false).is_err());
        assert!(hp.protect(&mut ok, 4, 0, false).is_err());
    }
}