#![no_std]
#![no_main]

// aya-ebpf path for RamShield XDP. Wire-compatible with shipping C main.c.
// Key types: [u64; 2] for BLOCKLIST, BLOCKLIST6, and BLOCKJA4.
// VLAN stripping: up to 4 tags (802.1Q + 802.1ad), fail-open.
// Identity-Aware XDP: parses TCP/UDP TLS ClientHello payloads in-kernel to
// compute JA4 fingerprints (`BLOCKJA4`) without dropping innocent CGNAT peers.
// Build: bpf-linker (prebuilt musl at ~/.local/bin/bpf-linker) + cargo build --target bpfel-unknown-none.

mod ja4_core;

use aya_ebpf::bindings::xdp_md;
use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::{lpm_trie::Key, Array, LpmTrie, LruHashMap, PerCpuArray, RingBuf},
    programs::XdpContext,
};
use core::mem;
use ja4_core::{JA4_INSPECT_WINDOW, Ja4Scratch, extract_tls_ja4_with_scratch};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

// 16-byte key matching C's __u64[2] layout.
// LRU_HASH: kernel auto-evicts coldest entry when full — no E2BIG under botnet flood.
#[map]
static BLOCKLIST: LruHashMap<[u64; 2], u64> = LruHashMap::with_max_entries(blocklist_cap_env(), 0);

#[map]
static BLOCKLIST6: LruHashMap<[u64; 2], u64> = LruHashMap::with_max_entries(blocklist_cap_env(), 0);

#[map]
static BLOCKCIDR: LpmTrie<[u64; 2], u8> = LpmTrie::with_max_entries(102_400, 0);

#[map]
static BLOCKCIDR6: LpmTrie<[u64; 2], u8> = LpmTrie::with_max_entries(102_400, 0);

/// Identity-Aware XDP JA4 TLS/QUIC fingerprint blocklist.
/// Key: 128-bit JA4 digest `[u64; 2]`, Value: monotonic expiry ns (`u64::MAX` = permanent).
#[map]
static BLOCKJA4: LruHashMap<[u64; 2], u64> = LruHashMap::with_max_entries(102_400, 0);

/// Rotating SipHash-2-4 challenge keys written by userspace: `[k0, k1, epoch_bucket]`.
#[map]
static CHALLENGE_KEYS: Array<u64> = Array::with_max_entries(3, 0);

// RingBuf for kernel→userspace drop events. 64KB default.
// Event: { ip: [u8; 16], ts_ns: u64, action: u8, slot: u8 }
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(65536, 0);

// Per-CPU drop counters. One u64 slot per CPU; zero cache-line contention.
#[map]
static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(6, 0);

/// Per-CPU JA4 inspection scratch buffers (keeps stack well below 512 bytes).
#[map]
static JA4_SCRATCH: PerCpuArray<Ja4Scratch> = PerCpuArray::with_max_entries(1, 0);

mod counter {
    pub const V4_DROP: u32 = 0;
    pub const V6_DROP: u32 = 1;
    pub const PASS: u32 = 2;
    pub const PARSE_FAIL: u32 = 3;
    pub const JA4_DROP: u32 = 4;
    #[allow(dead_code)]
    pub const COOKIE_DROP: u32 = 5;
}

#[inline(always)]
fn inc_counter(slot: u32) {
    let ptr = COUNTERS.get_ptr_mut(slot);
    if let Some(p) = ptr {
        // SAFETY: `get_ptr_mut` returned a valid pointer to this CPU's slot,
        // and XDP runs non-preemptibly per CPU, so no other writer aliases it.
        unsafe { *p += 1 };
    }
}

fn emit_drop_event(slot: u32, ip: &[u8; 16]) {
    // SAFETY: bpf_ktime_get_ns takes no arguments and has no preconditions.
    let ts = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
    let mut buf = [0u8; 26];
    buf[0..16].copy_from_slice(ip);
    buf[16..24].copy_from_slice(&ts.to_ne_bytes());
    buf[24] = 0;
    buf[25] = (slot & 0xFF) as u8;
    let _ = EVENTS.output(&buf, 0);
}

const ETH_P_8021Q: u16 = 0x8100_u16.to_be();
const ETH_P_8021AD: u16 = 0x88a8_u16.to_be();

#[inline(always)]
const fn blocklist_cap_env() -> u32 {
    match option_env!("BLOCKLIST_CAP") {
        Some(s) => {
            let bytes = s.as_bytes();
            let mut v: u32 = 0;
            let mut i = 0;
            while i < bytes.len() {
                let c = bytes[i];
                if c < b'0' || c > b'9' {
                    return 102_400;
                }
                v = v.saturating_mul(10).saturating_add((c - b'0') as u32);
                i += 1;
            }
            if v == 0 {
                102_400
            } else {
                v
            }
        }
        None => 102_400,
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[inline(always)]
fn copy_packet_window(
    ctx: &XdpContext,
    offset: usize,
    dst: &mut [u8; JA4_INSPECT_WINDOW],
) -> usize {
    let mut copied = 0usize;
    let start = ctx.data();
    let end = ctx.data_end();
    while copied < JA4_INSPECT_WINDOW {
        let cur = start + offset + copied;
        if cur + 1 > end {
            break;
        }
        // SAFETY: `cur + 1 <= end` verified against `ctx.data_end()`.
        dst[copied] = unsafe { *(cur as *const u8) };
        copied += 1;
    }
    copied
}

#[inline(always)]
fn check_l4_ja4_drop(
    ctx: &XdpContext,
    proto: IpProto,
    l4_off: usize,
    src_ip_bytes: &[u8; 16],
) -> bool {
    let (payload_off, is_quic) = match proto {
        IpProto::Tcp => {
            let Ok(tcp) = ptr_at::<TcpHdr>(ctx, l4_off) else {
                return false;
            };
            // SAFETY: `ptr_at` verified full `TcpHdr` is within packet bounds.
            let doff = (unsafe { (*tcp).doff() } as usize) * 4;
            if !(TcpHdr::LEN..=60).contains(&doff) {
                return false;
            }
            (l4_off + doff, false)
        }
        IpProto::Udp => {
            if ptr_at::<UdpHdr>(ctx, l4_off).is_err() {
                return false;
            }
            (l4_off + UdpHdr::LEN, true)
        }
        _ => return false,
    };

    // Quick pre-filter on first byte (`0x16` TLS record) before copying 384B window.
    let Ok(first_byte) = ptr_at::<u8>(ctx, payload_off) else {
        return false;
    };
    // SAFETY: `ptr_at` verified at least 1 byte exists at `payload_off`.
    let b0 = unsafe { *first_byte };
    if b0 != 0x16 && !(is_quic && b0 == 0x01) {
        return false;
    }

    let Some(scratch_ptr) = JA4_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: `JA4_SCRATCH` is a PerCpuArray and XDP runs non-preemptibly on a single CPU.
    let scratch = unsafe { &mut *scratch_ptr };
    let n = copy_packet_window(ctx, payload_off, &mut scratch.window);
    if !(42..=JA4_INSPECT_WINDOW).contains(&n) {
        return false;
    }
    if let Some(ja4) = extract_tls_ja4_with_scratch(
        &scratch.window[..n],
        is_quic,
        &mut scratch.ciphers,
        &mut scratch.exts,
    ) {
        // SAFETY: plain u64 read from BLOCKJA4 LruHashMap.
        if let Some(expiry) = unsafe { BLOCKJA4.get(&ja4.key) } {
            // SAFETY: bpf_ktime_get_ns takes no arguments and has no preconditions.
            let now = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
            if now < *expiry {
                inc_counter(counter::JA4_DROP);
                emit_drop_event(counter::JA4_DROP, src_ip_bytes);
                return true;
            }
        }
    }
    false
}

#[xdp]
pub fn ramshield_xdp(ctx: XdpContext) -> u32 {
    match try_ramshield_xdp(ctx) {
        Ok(action) => action,
        Err(()) => {
            inc_counter(counter::PARSE_FAIL);
            xdp_action::XDP_PASS
        }
    }
}

fn try_ramshield_xdp(ctx: XdpContext) -> Result<u32, ()> {
    let eth: *const EthHdr = ptr_at(&ctx, 0)?;
    // SAFETY: `ptr_at` verified the full EthHdr lies within packet bounds.
    let mut proto = unsafe { (*eth).ether_type } as u16;
    let mut l3_off = EthHdr::LEN;

    // Strip up to 4 VLAN tags (802.1Q / 802.1ad), matching C's loop.
    for _ in 0..4 {
        if proto != ETH_P_8021Q && proto != ETH_P_8021AD {
            break;
        }
        let vlan: *const [u8; 4] = ptr_at(&ctx, l3_off)?;
        // SAFETY: `ptr_at` verified all 4 VLAN header bytes are in bounds.
        proto = unsafe { core::ptr::read_unaligned((vlan as *const u8).add(2) as *const u16) };
        l3_off += 4;
    }

    if proto == EtherType::Ipv6 as u16 {
        let ip6: *const Ipv6Hdr = ptr_at(&ctx, l3_off)?;
        let mut key = [0u64; 2];
        let mut key_bytes = [0u8; 16];
        // SAFETY: `ptr_at` verified the full Ipv6Hdr is in bounds.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (*ip6).src_addr.as_ptr(),
                key.as_mut_ptr() as *mut u8,
                16,
            );
            key_bytes.copy_from_slice(core::slice::from_raw_parts(
                (*ip6).src_addr.as_ptr(),
                16,
            ));
        }
        // SAFETY: plain u64 read once from BLOCKLIST6.
        if let Some(v) = unsafe { BLOCKLIST6.get(&key) } {
            // SAFETY: bpf_ktime_get_ns takes no arguments and has no preconditions.
            let now = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
            if now < *v {
                inc_counter(counter::V6_DROP);
                emit_drop_event(counter::V6_DROP, &key_bytes);
                return Ok(xdp_action::XDP_DROP);
            }
        }
        if BLOCKCIDR6.get(&Key::new(128, key)).is_some() {
            inc_counter(counter::V6_DROP);
            emit_drop_event(counter::V6_DROP, &key_bytes);
            return Ok(xdp_action::XDP_DROP);
        }
        // SAFETY: `ptr_at` verified `Ipv6Hdr` is in bounds.
        let next_hdr = unsafe { (*ip6).next_hdr };
        if check_l4_ja4_drop(&ctx, next_hdr, l3_off + Ipv6Hdr::LEN, &key_bytes) {
            return Ok(xdp_action::XDP_DROP);
        }
        inc_counter(counter::PASS);
        return Ok(xdp_action::XDP_PASS);
    }

    if proto != EtherType::Ipv4 as u16 {
        inc_counter(counter::PASS);
        return Ok(xdp_action::XDP_PASS);
    }

    let ip: *const Ipv4Hdr = ptr_at(&ctx, l3_off)?;
    // SAFETY: `ptr_at` verified the full Ipv4Hdr is in bounds.
    let src_bytes = unsafe { (*ip).src_addr };
    let ihl = (unsafe { (*ip).ihl() } as usize) * 4;
    let l4_proto = unsafe { (*ip).proto };
    let mut key = [0u64; 2];
    // SAFETY: copies 4 bytes into distinct 16-byte local `key`.
    unsafe {
        core::ptr::copy_nonoverlapping(
            src_bytes.as_ptr(),
            key.as_mut_ptr() as *mut u8,
            4,
        );
    }
    let mut ipb = [0u8; 16];
    ipb[0..4].copy_from_slice(&src_bytes);
    // SAFETY: plain u64 read once from BLOCKLIST.
    if let Some(v) = unsafe { BLOCKLIST.get(&key) } {
        // SAFETY: bpf_ktime_get_ns takes no arguments and has no preconditions.
        let now = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
        if now < *v {
            inc_counter(counter::V4_DROP);
            emit_drop_event(counter::V4_DROP, &ipb);
            return Ok(xdp_action::XDP_DROP);
        }
    }
    if BLOCKCIDR.get(&Key::new(32, key)).is_some() {
        inc_counter(counter::V4_DROP);
        emit_drop_event(counter::V4_DROP, &ipb);
        return Ok(xdp_action::XDP_DROP);
    }
    if (Ipv4Hdr::LEN..=60).contains(&ihl)
        && check_l4_ja4_drop(&ctx, l4_proto, l3_off + ihl, &ipb)
    {
        return Ok(xdp_action::XDP_DROP);
    }
    inc_counter(counter::PASS);
    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

const _: Option<&xdp_md> = None;
