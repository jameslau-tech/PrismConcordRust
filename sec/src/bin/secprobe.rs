//! 真机自检：`cargo build --features hardware --target aarch64-unknown-linux-musl --bin secprobe`
//!
//! 一次性验证 M3 的 arena + 硬件提交是否正确：
//! 1. 设备 / arena 几何是否与驱动回报一致；
//! 2. 硬件加解密是否与软件实现**逐字节一致**（AES-256-GCM）；
//! 3. 认证失败是否被硬件拒绝（篡改 tag）；
//! 4. 并发跑一轮后槽位是否全部归还（无泄漏）；
//! 5. 顺便打一条吞吐对比，方便决定 `MIN_HW_BYTES` 是否合理。

use std::sync::Arc;
use std::time::Instant;

use concord_sec::{global_arena, global_device, mem_total_kib, recommended_arena_size, uapi};
use concord_sec::{nonce_for, AeadCipher, SecQuicHeaderKey, SecQuicKey, SoftAead};

fn main() {
    let mut failed = 0usize;

    let dev = match global_device() {
        Some(d) => d,
        None => {
            println!("[FAIL] 打不开 {}", uapi::DEV_PATH);
            std::process::exit(2);
        }
    };
    let info = dev.info();
    println!(
        "[OK]   device abi={} queue_depth={} max_batch={} max_op_len={} max_sessions={} alg_mask=0x{:x}",
        info.abi_version,
        info.queue_depth,
        info.max_batch,
        info.max_op_len,
        info.max_sessions,
        info.alg_mask
    );

    let arena = match global_arena() {
        Some(a) => a,
        None => {
            println!("[FAIL] arena 初始化/mmap 失败");
            std::process::exit(2);
        }
    };
    println!(
        "[OK]   arena {} B, slot_size={} B, slots={}, max_payload={} B (recommended={} B, mem_total={} KiB)",
        arena.arena_len(),
        arena.slot_size(),
        arena.nslots(),
        arena.max_payload(),
        recommended_arena_size(mem_total_kib()),
        mem_total_kib()
    );
    println!("[i]    free slots at start: {}", arena.free_slots());

    let key = [0x42u8; 32];
    let cipher = AeadCipher::new(&key).expect("AeadCipher::new");
    let soft = SoftAead::new(&key).expect("SoftAead::new");
    println!("[i]    is_hardware = {}", cipher.is_hardware());
    if !cipher.is_hardware() {
        println!("[FAIL] 没有走硬件路径（检查 PRISM_NO_HW_SEC / 会话槽 / arena）");
        failed += 1;
    }

    // ---- 1. 逐字节对拍：硬件 vs 软件 ----
    for &(len, aad_len) in &[(128usize, 0usize), (1408, 2), (4096, 16), (16384, 2)] {
        let aad = vec![0xA7u8; aad_len];
        let mut pt = vec![0u8; len];
        for (i, b) in pt.iter_mut().enumerate() {
            *b = (i * 31 % 251) as u8;
        }
        let nonce = [0x11u8; uapi::NONCE_LEN];

        let hw_ct = match cipher.encrypt_bytes(&nonce, &pt, &aad) {
            Ok(v) => v,
            Err(_) => {
                println!("[FAIL] encrypt {len} B 失败");
                failed += 1;
                continue;
            }
        };
        let sw_ct = soft.encrypt(&nonce, &pt, &aad).expect("soft encrypt");
        if hw_ct != sw_ct {
            println!("[FAIL] encrypt {len} B 与软件实现不一致");
            failed += 1;
            continue;
        }

        let back = match cipher.decrypt_bytes(&nonce, &hw_ct, &aad) {
            Ok(v) => v,
            Err(_) => {
                println!("[FAIL] decrypt {len} B 失败");
                failed += 1;
                continue;
            }
        };
        if back != pt {
            println!("[FAIL] decrypt {len} B 明文不一致");
            failed += 1;
            continue;
        }

        // 篡改 tag 必须报错（硬件返回 -EBADMSG 或回落软件后校验失败）
        let mut bad = hw_ct.clone();
        let n = bad.len();
        bad[n - 1] ^= 0x01;
        if cipher.decrypt_bytes(&nonce, &bad, &aad).is_ok() {
            println!("[FAIL] 篡改 tag 未被拒绝（{len} B）");
            failed += 1;
            continue;
        }

        println!("[OK]   AES-256-GCM {len} B (aad={aad_len}) 硬件 == 软件，篡改被拒绝");
    }

    // ---- 2. 并发 + 槽位泄漏检查 ----
    {
        let cipher = Arc::new(AeadCipher::new(&key).expect("AeadCipher::new"));
        let mut handles = Vec::new();
        for t in 0..4u8 {
            let c = cipher.clone();
            handles.push(std::thread::spawn(move || {
                let mut nonce = [0u8; uapi::NONCE_LEN];
                nonce[0] = t;
                let pt = vec![t; 2048];
                for _ in 0..64 {
                    let ct = c.encrypt_bytes(&nonce, &pt, b"\x00\x08").expect("enc");
                    let back = c.decrypt_bytes(&nonce, &ct, b"\x00\x08").expect("dec");
                    assert_eq!(back, pt);
                }
            }));
        }
        let mut join_err = false;
        for h in handles {
            if h.join().is_err() {
                join_err = true;
            }
        }
        let free = arena.free_slots();
        if join_err || free != arena.nslots() as usize {
            println!("[FAIL] 并发后槽位泄漏：free={} / total={}", free, arena.nslots());
            failed += 1;
        } else {
            println!("[OK]   4 线程 × 64 次往返，槽位全部归还（{free}/{}）", arena.nslots());
        }
    }

    // ---- 3. 吞吐粗测（1 核，含拷入拷出与 Vec 分配） ----
    for &len in &[1408usize, 16384] {
        let nonce = [0x22u8; uapi::NONCE_LEN];
        let pt = vec![0x5Au8; len];
        let iter = 2000;

        let t0 = Instant::now();
        for _ in 0..iter {
            let ct = cipher.encrypt_bytes(&nonce, &pt, b"").expect("enc");
            std::hint::black_box(&ct);
        }
        let hw = t0.elapsed().as_secs_f64();

        let t0 = Instant::now();
        for _ in 0..iter {
            let ct = soft.encrypt(&nonce, &pt, b"").expect("enc");
            std::hint::black_box(&ct);
        }
        let sw = t0.elapsed().as_secs_f64();

        println!(
            "[i]    {len:>5} B: hw {:>7.1} Mbps / soft {:>7.1} Mbps ({:.2}x)",
            (len * iter) as f64 * 8.0 / hw / 1e6,
            (len * iter) as f64 * 8.0 / sw / 1e6,
            sw / hw
        );
    }

    // ---- 4. QUIC 载荷 AEAD：AES-128-GCM + pn 异或 nonce + 原地语义 ----
    {
        let qkey = [0x33u8; 16];
        let mut ivb = [0u8; uapi::NONCE_LEN];
        for (i, b) in ivb.iter_mut().enumerate() {
            *b = (i * 7 + 3) as u8;
        }
        match SecQuicKey::new(&qkey, ivb) {
            Ok(qk) => {
                let soft = SoftAead::new(&qkey).expect("SoftAead");
                println!("[i]    quic: is_hardware = {}", qk.is_hardware());

                let mut bad = 0usize;
                for &pn in &[0u64, 1, 7, 0x0102_0304, u64::MAX] {
                    for &(hdr, payload) in &[(5usize, 1usize), (8, 64), (12, 1200), (12, 1400)] {
                        let mut buf = vec![0xD5u8; hdr + payload];
                        let header = buf[..hdr].to_vec();
                        if qk.encrypt_in_place(pn, &mut buf, hdr).is_err() {
                            bad += 1;
                            continue;
                        }
                        let nonce = nonce_for(&ivb, pn);
                        let want = soft
                            .encrypt(&nonce, &vec![0xD5u8; payload], &header)
                            .expect("soft enc");
                        if &buf[hdr..] != &want[..] || &buf[..hdr] != &header[..] {
                            bad += 1;
                            continue;
                        }
                        if qk.decrypt_in_place(pn, &mut buf, hdr).is_err() {
                            bad += 1;
                            continue;
                        }
                        if buf.len() != hdr + payload || !buf[hdr..].iter().all(|&b| b == 0xD5) {
                            bad += 1;
                        }
                    }
                }
                if bad == 0 {
                    println!("[OK]   quic: 5 个 pn × 4 种尺寸，硬件 == 软件，头部保留、原地还原");
                } else {
                    println!("[FAIL] quic 对拍失败 {bad} 例");
                    failed += 1;
                }

                // 吞吐：1200 B 包（QUIC 典型载荷）
                let (hdr, payload, iter) = (12usize, 1200usize, 5000usize);
                let t0 = Instant::now();
                for i in 0..iter {
                    let mut buf = vec![0x5Au8; hdr + payload];
                    let _ = qk.encrypt_in_place(i as u64, &mut buf, hdr);
                    std::hint::black_box(&buf);
                }
                let hwq = t0.elapsed().as_secs_f64();

                let t0 = Instant::now();
                for i in 0..iter {
                    let nonce = nonce_for(&ivb, i as u64);
                    let ct = soft
                        .encrypt(&nonce, &vec![0x5Au8; payload], &[0u8; 12])
                        .expect("soft enc");
                    std::hint::black_box(&ct);
                }
                let swq = t0.elapsed().as_secs_f64();

                println!(
                    "[i]    quic 1200 B 包: hw {:>7.1} Mbps / soft {:>7.1} Mbps ({:.2}x), hw ~{:.0}k pkt/s",
                    (payload * iter) as f64 * 8.0 / hwq / 1e6,
                    (payload * iter) as f64 * 8.0 / swq / 1e6,
                    swq / hwq,
                    iter as f64 / hwq / 1e3
                );
            }
            Err(e) => {
                println!("[FAIL] SecQuicKey::new: {e}");
                failed += 1;
            }
        }
    }

    // ---- 5. QUIC 头部保护（AES-ECB 单块，软件实现） ----
    {
        let hp_key = [0x44u8; 16];
        match SecQuicHeaderKey::new(&hp_key) {
            Ok(hp) => {
                let mut ok = 0usize;
                let mut bad = 0usize;
                for &(long_header, pn_len, hdr_len, total) in
                    &[(false, 1usize, 5usize, 1200usize), (false, 4, 8, 1400), (true, 2, 12, 64)]
                {
                    let mut buf: Vec<u8> = (0..total).map(|i| (i * 29 % 251) as u8).collect();
                    buf[0] = (buf[0] & !0x03) | ((pn_len as u8 - 1) & 0x03);
                    let orig = buf.clone();
                    let pn_offset = hdr_len - pn_len;
                    if hp.protect(&mut buf, pn_offset, pn_len, long_header).is_err() {
                        bad += 1;
                        continue;
                    }
                    let masked = buf[..hdr_len] != orig[..hdr_len];
                    match hp.unprotect(&mut buf, pn_offset, long_header) {
                        Ok(n) if n == pn_len && masked && buf == orig => ok += 1,
                        _ => bad += 1,
                    }
                }
                if bad == 0 {
                    println!("[OK]   quic hp: 短头/长头 3 组，掩码生效且 unprotect 完全还原（{ok} 组）");
                } else {
                    println!("[FAIL] quic hp 失败 {bad} 组");
                    failed += 1;
                }

                // 单块 ECB 的吞吐参考（每包一次，1200 B 包的 1/75）
                let iter = 50_000usize;
                let sample = [0x3Cu8; 16];
                let t0 = Instant::now();
                for _ in 0..iter {
                    let m = hp.mask(&sample).expect("mask");
                    std::hint::black_box(&m);
                }
                let el = t0.elapsed().as_secs_f64();
                println!(
                    "[i]    quic hp mask: {:.1} ns/次, {:.0}k pkt/s（单核）",
                    el / iter as f64 * 1e9,
                    iter as f64 / el / 1e3
                );
            }
            Err(e) => {
                println!("[FAIL] SecQuicHeaderKey::new: {e}");
                failed += 1;
            }
        }
    }

    if failed == 0 {
        println!("\n[PASS] M3 arena + 硬提交自检全部通过");
    } else {
        println!("\n[FAIL] {failed} 项未通过");
        std::process::exit(1);
    }
}