//! Identity-Aware XDP JA4 TLS/QUIC fingerprinting and SipHash-2-4 challenge
//! cookie primitives shared identically with the `#![no_std]` eBPF kernel code.

use serde::{Deserialize, Serialize};
use std::fmt;

include!("../../ramshield-xdp/ramshield-xdp-bpf/src/ja4_core.rs");

/// Strongly-typed 128-bit JA4 map key matching the eBPF `BLOCKJA4` map key (`[u64; 2]`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Ja4Key(pub [u64; 2]);

impl Ja4Key {
    pub fn to_hex(self) -> String {
        format!("{:016x}{:016x}", self.0[0], self.0[1])
    }

    pub fn from_hex(s: &str) -> Result<Self, &'static str> {
        let trimmed = s.trim();
        // Accept either raw 32-char hex digest OR `<ja4_a>_<32-char hex>` human form.
        let hex_part = match trimmed.rsplit_once('_') {
            Some((_, suffix)) if suffix.len() == 32 => suffix,
            _ => trimmed,
        };
        if hex_part.len() != 32 {
            return Err("JA4 key must be 32 hex chars or <ja4_a>_<32-hex>");
        }
        let hi = u64::from_str_radix(&hex_part[..16], 16).map_err(|_| "invalid JA4 hex prefix")?;
        let lo = u64::from_str_radix(&hex_part[16..], 16).map_err(|_| "invalid JA4 hex suffix")?;
        Ok(Self([hi, lo]))
    }
}

impl fmt::Debug for Ja4Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ja4Key({})", self.to_hex())
    }
}

impl fmt::Display for Ja4Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Userspace representation of an extracted JA4 TLS/QUIC fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja4Fingerprint {
    pub ja4_a: String,
    pub key: Ja4Key,
    pub human_id: String,
    pub cipher_count: u8,
    pub ext_count: u8,
}

impl Ja4Fingerprint {
    pub fn from_raw(raw: Ja4Raw) -> Self {
        let ja4_a = String::from_utf8_lossy(&raw.ja4_a).into_owned();
        let key = Ja4Key(raw.key);
        let human_id = format!("{ja4_a}_{}", key.to_hex());
        Self {
            ja4_a,
            key,
            human_id,
            cipher_count: raw.cipher_count,
            ext_count: raw.ext_count,
        }
    }

    /// Inspect a TLS Record (`0x16`) or QUIC CRYPTO (`0x01`) ClientHello payload.
    pub fn extract(payload: &[u8], is_quic: bool) -> Option<Self> {
        extract_tls_ja4(payload, is_quic).map(Self::from_raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_client_hello(
        ciphers: &[u16],
        exts: &[(u16, Vec<u8>)],
        legacy_ver: u16,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&legacy_ver.to_be_bytes());
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0); // session_id len = 0
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1); // compression len = 1
        body.push(0); // null compression

        let mut ext_bytes = Vec::new();
        for (ty, data) in exts {
            ext_bytes.extend_from_slice(&ty.to_be_bytes());
            ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext_bytes.extend_from_slice(data);
        }
        body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_bytes);

        let hs_len = body.len();
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&0x0301u16.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn ja4_ignores_grease_and_sorts_order_invariantly() {
        let sni = b"\x00\x0e\x00\x00\x0bexample.com".to_vec();
        let alpn = b"\x00\x03\x02h2".to_vec();
        let sup_ver = vec![0x04, 0x0a, 0x0a, 0x03, 0x04]; // GREASE + TLS 1.3

        let ch1 = build_test_client_hello(
            &[0x0a0a, 0x1301, 0x1302, 0xc02f],
            &[
                (0x0000, sni.clone()),
                (0x0010, alpn.clone()),
                (0x002b, sup_ver.clone()),
                (0x000d, vec![0x00, 0x02, 0x04, 0x03]),
            ],
            0x0303,
        );
        // Reversed cipher/extension order + extra GREASE -> must yield identical JA4!
        let ch2 = build_test_client_hello(
            &[0xc02f, 0x1302, 0x2a2a, 0x1301],
            &[
                (0x000d, vec![0x00, 0x02, 0x04, 0x03]),
                (0x002b, sup_ver),
                (0x4a4a, vec![]),
                (0x0010, alpn),
                (0x0000, sni),
            ],
            0x0303,
        );

        let f1 = Ja4Fingerprint::extract(&ch1, false).unwrap();
        let f2 = Ja4Fingerprint::extract(&ch2, false).unwrap();
        assert_eq!(f1.ja4_a, "t13d0304h2");
        assert_eq!(f1.key, f2.key);
        assert_eq!(
            Ja4Key::from_hex(&f1.human_id).unwrap(),
            f1.key,
            "human_id roundtrip must decode back to exact Ja4Key"
        );
    }

    #[test]
    fn siphash24_rfc_test_vector_matches() {
        // Official SipHash-2-4 test vector for key 00..0f and 15-byte message 00..0e:
        // expected little-endian result = 0xa129ca6149be45e5
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
        let msg: [u8; 15] = core::array::from_fn(|i| i as u8);
        assert_eq!(siphash24(k0, k1, &msg), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn challenge_cookie_accepts_current_and_prev_epoch_only() {
        let ip = [192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let token = compute_challenge_cookie(0x1122, 0x3344, &ip, 443, 100);
        assert!(verify_challenge_cookie(
            0x1122, 0x3344, &ip, 443, 100, token
        ));
        assert!(verify_challenge_cookie(
            0x1122, 0x3344, &ip, 443, 101, token
        ));
        assert!(!verify_challenge_cookie(
            0x1122, 0x3344, &ip, 443, 102, token
        ));
        assert!(!verify_challenge_cookie(
            0x1122, 0x3344, &ip, 8443, 100, token
        ));
    }
}
