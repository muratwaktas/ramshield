// Shared `#![no_std]` cryptographic challenge cookie (SipHash-2-4) and
// zero-allocation JA4 TLS/QUIC ClientHello fingerprint extractor.
//
// Designed for both the Linux eBPF XDP verifier (bounded loops, tiny stack,
// zero panics) and userspace `ramshield-types` / `ramshield-cgnat` / tests.

pub const JA4_MAX_CIPHERS: usize = 32;
pub const JA4_MAX_EXTS: usize = 32;
pub const JA4_INSPECT_WINDOW: usize = 384;

/// Per-CPU scratch space used in eBPF XDP to keep the 512-byte BPF stack tiny.
#[repr(C)]
pub struct Ja4Scratch {
    pub window: [u8; JA4_INSPECT_WINDOW],
    pub ciphers: [u16; JA4_MAX_CIPHERS],
    pub exts: [u16; JA4_MAX_EXTS],
}

/// Compact kernel-ready JA4 representation (`[u64; 2]` matches BPF LruHashMap key).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(C, align(8))]
pub struct Ja4Raw {
    /// Canonical 10-byte JA4_a prefix, e.g. `b"t13d1516h2"`.
    pub ja4_a: [u8; 10],
    /// 128-bit collision-resistant digest over `ja4_a` + sorted cipher suites +
    /// sorted extensions + ALPN (used directly as the BPF `BLOCKJA4` map key).
    pub key: [u64; 2],
    pub cipher_count: u8,
    pub ext_count: u8,
}

#[inline(always)]
const fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Pure `#![no_std]` SipHash-2-4 keyed 64-bit PRF.
#[inline]
pub fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let blocks = data.len() / 8;
    let mut idx = 0usize;
    while idx < blocks {
        let base = idx * 8;
        let m = u64::from_le_bytes([
            data[base],
            data[base + 1],
            data[base + 2],
            data[base + 3],
            data[base + 4],
            data[base + 5],
            data[base + 6],
            data[base + 7],
        ]);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
        idx += 1;
    }

    let tail_start = blocks * 8;
    let rem = data.len() - tail_start;
    let mut b = ((data.len() as u64) & 0xff) << 56;
    let mut shift = 0u32;
    let mut pos = tail_start;
    while pos < tail_start + rem {
        b |= (data[pos] as u64) << shift;
        shift += 8;
        pos += 1;
    }

    v3 ^= b;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

/// Derive a stateless 64-bit cryptographic challenge token bound to source IP,
/// destination port, and epoch bucket.
#[allow(dead_code)]
#[inline]
pub fn compute_challenge_cookie(
    k0: u64,
    k1: u64,
    src_ip: &[u8; 16],
    dst_port: u16,
    epoch_bucket: u32,
) -> u64 {
    let mut msg = [0u8; 22];
    let mut i = 0usize;
    while i < 16 {
        msg[i] = src_ip[i];
        i += 1;
    }
    let port_be = dst_port.to_be_bytes();
    msg[16] = port_be[0];
    msg[17] = port_be[1];
    let epoch_be = epoch_bucket.to_be_bytes();
    msg[18] = epoch_be[0];
    msg[19] = epoch_be[1];
    msg[20] = epoch_be[2];
    msg[21] = epoch_be[3];
    siphash24(k0, k1, &msg)
}

/// Constant-time verification accepting the current or immediately preceding
/// epoch bucket so epoch rotations do not drop in-flight handshakes.
#[allow(dead_code)]
#[inline]
pub fn verify_challenge_cookie(
    k0: u64,
    k1: u64,
    src_ip: &[u8; 16],
    dst_port: u16,
    current_bucket: u32,
    token: u64,
) -> bool {
    let cur = compute_challenge_cookie(k0, k1, src_ip, dst_port, current_bucket);
    let prev = compute_challenge_cookie(
        k0,
        k1,
        src_ip,
        dst_port,
        current_bucket.saturating_sub(1),
    );
    ((cur ^ token) == 0) | ((prev ^ token) == 0)
}

#[inline(always)]
pub const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) == (val & 0xff))
}

#[inline(always)]
fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    if off + 2 > buf.len() {
        return None;
    }
    Some(u16::from_be_bytes([buf[off], buf[off + 1]]))
}

#[inline(always)]
fn read_u24_be(buf: &[u8], off: usize) -> Option<usize> {
    if off + 3 > buf.len() {
        return None;
    }
    Some(((buf[off] as usize) << 16) | ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize))
}

#[inline(always)]
fn bounded_insertion_sort(arr: &mut [u16; 32], count: usize) {
    let n = if count > 32 { 32 } else { count };
    let mut i = 1usize;
    while i < 32 {
        if i >= n {
            break;
        }
        let key = arr[i];
        let mut j = i;
        while j > 0 {
            if arr[j - 1] > key {
                arr[j] = arr[j - 1];
                j -= 1;
            } else {
                break;
            }
        }
        arr[j] = key;
        i += 1;
    }
}

#[inline(always)]
fn two_digits(v: u8) -> [u8; 2] {
    let clamped = if v > 99 { 99 } else { v };
    [b'0' + (clamped / 10), b'0' + (clamped % 10)]
}

#[inline(always)]
fn tls_ver_chars(ver: u16) -> [u8; 2] {
    match ver {
        0x0304 => *b"13",
        0x0303 => *b"12",
        0x0302 => *b"11",
        0x0301 => *b"10",
        0x0300 => *b"s3",
        _ => *b"00",
    }
}

/// Extract a JA4 fingerprint from a TLS Record (`0x16`) or raw Handshake (`0x01`)
/// ClientHello slice. Works identically in `#![no_std]` eBPF and userspace.
#[allow(dead_code)]
pub fn extract_tls_ja4(payload: &[u8], is_quic: bool) -> Option<Ja4Raw> {
    let mut ciphers = [0u16; JA4_MAX_CIPHERS];
    let mut exts = [0u16; JA4_MAX_EXTS];
    extract_tls_ja4_with_scratch(payload, is_quic, &mut ciphers, &mut exts)
}

/// Scratch-backed variant used by eBPF XDP (`PerCpuArray`) to stay far below the 512B BPF stack limit.
pub fn extract_tls_ja4_with_scratch(
    payload: &[u8],
    is_quic: bool,
    ciphers: &mut [u16; JA4_MAX_CIPHERS],
    exts: &mut [u16; JA4_MAX_EXTS],
) -> Option<Ja4Raw> {
    // Support either TLS record-framed ClientHello (0x16, 0x03, 0x0X, len_hi, len_lo, 0x01...)
    // or raw QUIC CRYPTO ClientHello starting directly at handshake type 0x01.
    let mut off = if payload.len() >= 6 && payload[0] == 0x16 && payload[5] == 0x01 {
        5
    } else if payload.len() >= 4 && payload[0] == 0x01 && is_quic {
        0
    } else {
        return None;
    };

    // Handshake header: type(1) + length(3) + legacy_version(2) + random(32) = 38 bytes
    if off + 38 > payload.len() || payload[off] != 0x01 {
        return None;
    }
    let _hs_len = read_u24_be(payload, off + 1)?;
    let legacy_ver = read_u16_be(payload, off + 4)?;
    off += 38;

    // Session ID
    if off >= payload.len() {
        return None;
    }
    let sid_len = payload[off] as usize;
    off += 1;
    if sid_len > 32 || off + sid_len > payload.len() {
        return None;
    }
    off += sid_len;

    // Cipher suites
    let cs_len = read_u16_be(payload, off)? as usize;
    off += 2;
    if (cs_len & 1) != 0 || cs_len > 512 || off + cs_len > payload.len() {
        return None;
    }
    let mut cipher_count: usize = 0;
    let mut cs_off = 0usize;
    let mut iter = 0usize;
    while iter < JA4_MAX_CIPHERS {
        if cs_off + 2 > cs_len {
            break;
        }
        let suite = read_u16_be(payload, off + cs_off)?;
        if !is_grease(suite) && cipher_count < JA4_MAX_CIPHERS {
            ciphers[cipher_count] = suite;
            cipher_count += 1;
        }
        cs_off += 2;
        iter += 1;
    }
    off += cs_len;

    // Compression methods
    if off >= payload.len() {
        return None;
    }
    let comp_len = payload[off] as usize;
    off += 1;
    if comp_len == 0 || off + comp_len > payload.len() {
        return None;
    }
    off += comp_len;

    // Extensions (optional, though almost always present in modern TLS)
    let mut ext_count_all: usize = 0;
    let mut ext_sort_count: usize = 0;
    let mut has_sni = false;
    let mut alpn = *b"00";
    let mut negotiated_ver = legacy_ver;

    if off + 2 <= payload.len() {
        let exts_total_len = read_u16_be(payload, off)? as usize;
        off += 2;
        let exts_end = off.saturating_add(exts_total_len);
        let bounded_end = if exts_end > payload.len() {
            payload.len()
        } else {
            exts_end
        };

        let mut ext_iter = 0usize;
        while ext_iter < JA4_MAX_EXTS {
            if off + 4 > bounded_end {
                break;
            }
            let ext_type = read_u16_be(payload, off)?;
            let ext_len = read_u16_be(payload, off + 2)? as usize;
            off += 4;
            let data_avail = if off + ext_len <= bounded_end {
                ext_len
            } else {
                bounded_end - off
            };

            if !is_grease(ext_type) {
                ext_count_all += 1;
                if ext_type == 0x0000 {
                    has_sni = data_avail > 0;
                } else if ext_type == 0x0010 {
                    // ALPN: list_len(2) + proto_len(1) + proto_bytes
                    if data_avail >= 4 {
                        let first_len = payload[off + 2] as usize;
                        if first_len >= 1 && 3 + first_len <= data_avail {
                            let b0 = payload[off + 3];
                            let b1 = payload[off + 3 + first_len - 1];
                            alpn = [
                                if b0.is_ascii_alphanumeric() { b0 } else { b'0' },
                                if b1.is_ascii_alphanumeric() { b1 } else { b'0' },
                            ];
                        }
                    }
                } else {
                    if ext_type == 0x002b && data_avail >= 3 {
                        // supported_versions: list_len(1) + versions...
                        let list_len = payload[off] as usize;
                        let mut v_idx = 0usize;
                        let mut max_v = 0u16;
                        while v_idx < 8 {
                            if 1 + v_idx * 2 + 2 > data_avail || v_idx * 2 + 2 > list_len {
                                break;
                            }
                            if let Some(v) = read_u16_be(payload, off + 1 + v_idx * 2)
                                && !is_grease(v)
                                && v > max_v
                            {
                                max_v = v;
                            }
                            v_idx += 1;
                        }
                        if max_v != 0 {
                            negotiated_ver = max_v;
                        }
                    }
                    if ext_sort_count < JA4_MAX_EXTS {
                        exts[ext_sort_count] = ext_type;
                        ext_sort_count += 1;
                    }
                }
            }

            off += data_avail;
            if data_avail < ext_len {
                break;
            }
            ext_iter += 1;
        }
    }

    bounded_insertion_sort(ciphers, cipher_count);
    bounded_insertion_sort(exts, ext_sort_count);

    let ver_bytes = tls_ver_chars(negotiated_ver);
    let cs_digits = two_digits(cipher_count as u8);
    let ext_digits = two_digits(ext_count_all as u8);
    let ja4_a = [
        if is_quic { b'q' } else { b't' },
        ver_bytes[0],
        ver_bytes[1],
        if has_sni { b'd' } else { b'i' },
        cs_digits[0],
        cs_digits[1],
        ext_digits[0],
        ext_digits[1],
        alpn[0],
        alpn[1],
    ];

    // Derive deterministic 128-bit digest using two domain-separated SipHash-2-4 passes
    // over `ja4_a` + sorted cipher suites + sorted extension IDs.
    let mut h0 = siphash24(0x5241_4d53_4849_454c, 0x4a41_345f_4b45_5930, &ja4_a);
    let mut h1 = siphash24(0x4a41_345f_4b45_5931, 0x4445_4645_4e53_4521, &ja4_a);

    let mut i = 0usize;
    while i < JA4_MAX_CIPHERS {
        if i >= cipher_count {
            break;
        }
        let b = ciphers[i].to_be_bytes();
        h0 = siphash24(h0, h1 ^ (i as u64), &b);
        h1 = siphash24(h1, h0.rotate_left(17), &b);
        i += 1;
    }

    let mut j = 0usize;
    while j < JA4_MAX_EXTS {
        if j >= ext_sort_count {
            break;
        }
        let b = exts[j].to_be_bytes();
        h0 = siphash24(h0 ^ 0xff00, h1.wrapping_add(j as u64), &b);
        h1 = siphash24(h1 ^ 0x00ff, h0.rotate_right(13), &b);
        j += 1;
    }

    Some(Ja4Raw {
        ja4_a,
        key: [h0, h1],
        cipher_count: cipher_count as u8,
        ext_count: ext_count_all as u8,
    })
}
