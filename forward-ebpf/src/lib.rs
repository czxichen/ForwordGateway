#![no_std]

use aya_ebpf::{
    bindings::xdp_action,
    macros::map,
    maps::{LpmTrie, XskMap, lpm_trie::Key},
    programs::XdpContext,
};
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::Ipv4Hdr,
};

#[allow(unused)]
use aya_log_ebpf::info;

const NET_192: u32 = u32::from_be_bytes([192, 168, 0, 0]);
const MASK_192: u32 = u32::from_be_bytes([255, 255, 0, 0]);

const NET_10: u32 = u32::from_be_bytes([10, 0, 0, 0]);
const MASK_10: u32 = u32::from_be_bytes([255, 0, 0, 0]);

const NET_172: u32 = u32::from_be_bytes([172, 16, 0, 0]);
const MASK_172: u32 = u32::from_be_bytes([255, 240, 0, 0]);

#[map(name = "network_packets")]
static PACKET: XskMap = XskMap::with_max_entries(1, 0);

#[map(name = "network_ipnets")]
static IPNET: LpmTrie<u32, u8> = LpmTrie::<u32, u8>::with_max_entries(10240, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Option<*const T> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    if start + offset + len > end {
        return None;
    }

    return Some((start + offset) as *const T);
}

#[inline]
pub fn network_forward(mut ctx: XdpContext) -> Option<u32> {
    let ethhdr: *const EthHdr = ptr_at(&ctx, 0)?; // 
    match unsafe { (*ethhdr).ether_type } {
        EtherType::Ipv4 => return forward_ipv4(&mut ctx, EthHdr::LEN),
        EtherType::Ipv6 => return forward_ipv6(&mut ctx, EthHdr::LEN),
        _ => {}
    }

    return Some(xdp_action::XDP_PASS);
}

fn forward_ipv4(ctx: &mut XdpContext, offset: usize) -> Option<u32> {
    let ipv4hdr: *const Ipv4Hdr = ptr_at(&ctx, offset)?;

    let dst = u32::from_be_bytes(unsafe { (&*ipv4hdr).dst_addr });
    if (dst & MASK_10) == NET_10 || (dst & MASK_172) == NET_172 || (dst & MASK_192) == NET_192 {
        return Some(xdp_action::XDP_PASS);
    }

    if IPNET.get(&Key::new(32, dst.to_be())).is_some() {
        return Some(xdp_action::XDP_PASS);
    }

    return Some(PACKET.redirect(0, 0).unwrap_or(xdp_action::XDP_ABORTED));
}

fn forward_ipv6(_ctx: &mut XdpContext, _offset: usize) -> Option<u32> {
    return Some(xdp_action::XDP_PASS);
}
