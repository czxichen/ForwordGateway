use anyhow::anyhow;
use aya::{Ebpf, maps::XskMap, programs::Xdp};
use bytes::Bytes;
use futures::StreamExt;
use kanal::Receiver;
use once_cell::sync::Lazy;
use rtnetlink::sys::AsyncSocket;
use std::{
    io::Write,
    os::fd::AsRawFd,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::io::unix::AsyncFd;
use xsk_rs::{
    FillQueue, FrameDesc, RxQueue, Socket, TxQueue, Umem,
    config::{BindFlags, Interface, LibxdpFlags, SocketConfig, UmemConfig, XdpFlags},
    umem::frame::DataMut,
};

use crate::{
    handle::PacketHandler,
    transport::{Transport, TransportAddressConfig},
};

static MAC_IPV4: Lazy<[AtomicU64; 65535]> =
    Lazy::new(|| std::array::from_fn(|_i| AtomicU64::new(0)));

#[inline]
fn mac_to_u64(mac: &[u8; 6]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[2..].copy_from_slice(mac);
    u64::from_be_bytes(bytes)
}

#[inline]
fn u64_to_mac(value: u64) -> [u8; 6] {
    let bytes = value.to_be_bytes();
    let mac_slice = &bytes[2..];
    mac_slice.try_into().unwrap()
}

#[allow(unused)]
#[inline]
pub fn mac2ip(mac: &[u8; 6], address: u32) {
    MAC_IPV4[(address as u16) as usize].store(mac_to_u64(mac), Ordering::Relaxed);
}

#[allow(unused)]
#[inline]
pub fn ip2mac(address: u32) -> [u8; 6] {
    u64_to_mac(MAC_IPV4[(address as u16) as usize].load(Ordering::Relaxed))
}

fn motnitor_gateway() -> anyhow::Result<Arc<AtomicU64>> {
    let mac = Arc::new(AtomicU64::new(0));
    let gateway = netdev::get_default_gateway().expect("query default gateway failed");
    mac.store(mac_to_u64(&gateway.mac_addr.octets()), Ordering::Relaxed);

    log::debug!("default gateway mac {}", gateway.mac_addr.address());

    let (mut conn, _, mut message) = rtnetlink::new_connection().unwrap();
    let addr = rtnetlink::sys::SocketAddr::new(0, rtnetlink::constants::RTMGRP_IPV4_ROUTE);
    conn.socket_mut()
        .socket_mut()
        .bind(&addr)
        .expect("Failed to bind");

    let gateway = mac.clone();

    tokio::spawn(conn);
    tokio::spawn(async move {
        while let Some(_) = message.next().await {
            if let Ok(gateway) = netdev::get_default_gateway() {
                log::debug!("default gateway update {}", gateway.mac_addr.address());
                mac.store(mac_to_u64(&gateway.mac_addr.octets()), Ordering::Relaxed);
            }
        }
    });
    return Ok(gateway);
}

#[allow(unused)]
pub struct Device {
    pub ebpf: Ebpf,
}

impl Device {
    pub async fn new(
        iface: &str,
        xdp: &str,
        xsk: &str,
        ips: &str,
        btf: &[u8],
        peers: Vec<TransportAddressConfig>,
    ) -> anyhow::Result<()> {
        const FRAME_COUNT: u32 = 2048;

        let mac = netdev::get_interfaces()
            .iter()
            .filter(|v| v.name == iface)
            .map(|v| v.mac_addr)
            .last()
            .expect(&format!("not found interface {iface}"))
            .expect(&format!("query {iface} mac address failed"))
            .octets();

        let gateway = motnitor_gateway()?;

        let mut ebpf = aya::Ebpf::load(btf)?;

        aya_log::EbpfLogger::init(&mut ebpf)?;

        let mut xsk: XskMap<_> = match ebpf.take_map(xsk) {
            Some(xsk) => xsk.try_into()?,
            None => return Err(anyhow!("xsk map {xsk} not found")),
        };

        let (um, descs) = Umem::new(
            UmemConfig::default(),
            FRAME_COUNT.try_into().expect("frame count can't 0"),
            false,
        )?;

        let tx_desc = descs[..FRAME_COUNT as usize / 2].to_vec();

        let rx_desc = descs[FRAME_COUNT as usize / 2..].to_vec();

        let (tx, rx, queue) = unsafe {
            Socket::new(
                SocketConfig::builder()
                    .bind_flags(BindFlags::XDP_USE_NEED_WAKEUP)
                    .xdp_flags(XdpFlags::all())
                    .libxdp_flags(LibxdpFlags::XSK_LIBXDP_FLAGS_INHIBIT_PROG_LOAD)
                    .build(),
                &um,
                &Interface::from_str(iface)?,
                0,
            )
        }?;

        xsk.set(0, rx.fd().as_raw_fd(), 0)?;

        let fill = match queue {
            Some((fill, _)) => fill,
            None => return Err(anyhow!("fill queue is none")),
        };

        let (tx_sender, tx_recver) = kanal::bounded(2048);

        let handler = PacketHandler::new(
            &mut ebpf,
            ips,
            tx_sender.clone(),
            crate::transport::TransportAddress::new(peers, tx_sender.clone())?,
        )?;

        let send = tokio::spawn(xsk_send(um.clone(), tx, tx_desc, tx_recver, mac, gateway));
        let recv = tokio::spawn(xsk_recv(um.clone(), rx, fill, rx_desc, handler));

        let program: &mut Xdp = match ebpf.program_mut(xdp) {
            Some(xdp) => xdp.try_into()?,
            None => return Err(anyhow!("xdp program {xdp} not found")),
        };

        program.load()?;
        program.attach(iface, aya::programs::XdpFlags::default())?;

        tokio::select! {
            _ = send => {
                log::info!("xsk send processor exit");
            }
            _ = recv => {
                log::info!("xsk recv processor exit");
            }
        }

        return Ok(());
    }
}

// 从本地拦截数据
async fn xsk_recv<T: Transport>(
    um: Umem,
    mut queue: RxQueue,
    mut fill: FillQueue,
    mut desc: Vec<FrameDesc>,
    mut handler: PacketHandler<T>,
) {
    let reader = AsyncFd::new(queue.fd().as_raw_fd()).expect("queue fd convert to async fd failed");

    loop {
        if let Err(err) = unsafe { fill.produce_and_wakeup(&desc, queue.fd_mut(), 10) } {
            log::error!("produce_and_wakeup failed {}", err);
        }
        match reader.readable().await {
            Ok(mut readable) => {
                while let size = unsafe { queue.consume(&mut desc) }
                    && size > 0
                {
                    let mut buffer = Vec::new();
                    for data in desc.iter().take(size) {
                        let raw = unsafe { um.data(data) };
                        log::debug!("recv data: {}", raw.len());
                        buffer.push(Bytes::copy_from_slice(&raw));
                    }
                    handler.forward(&buffer);
                }

                readable.clear_ready();
            }
            Err(err) => {
                log::error!("async fd wait readable failed {}", err);
                break;
            }
        }
    }
}

// 写入数据到本地
async fn xsk_send(
    um: Umem,
    mut queue: TxQueue,
    mut desc: Vec<FrameDesc>,
    recver: Receiver<Bytes>,
    mac: [u8; 6],
    gateway: Arc<AtomicU64>,
) {
    let recver = recver.as_async();
    while let Ok(data) = recver.recv().await {
        if data.len() < network_types::eth::EthHdr::LEN {
            continue;
        }
        let gateway_mac = u64_to_mac(gateway.load(std::sync::atomic::Ordering::Relaxed));
        let mut index = 0;

        write_date(
            &mut unsafe { um.data_mut(&mut desc[index]) },
            gateway_mac,
            mac,
            &data[network_types::eth::EthHdr::LEN - 2..],
        )
        .unwrap_or_default();

        index += 1;
        for _ in 1..desc.len() {
            if let Some(data) = recver.try_recv().expect("recver channel closed") {
                if data.len() < network_types::eth::EthHdr::LEN {
                    continue;
                }
                write_date(
                    &mut unsafe { um.data_mut(&mut desc[index]) },
                    mac,
                    gateway_mac,
                    &data[network_types::eth::EthHdr::LEN - 2..],
                )
                .unwrap_or_default();
                index += 1;
                continue;
            }
            break;
        }

        #[cfg(debug_assertions)]
        log::info!("send to local {index}");

        if let Err(err) = unsafe { queue.produce_and_wakeup(&desc[..index]) } {
            log::error!("produce_and_wakeup error {}", err)
        }
    }
}

#[inline]
fn write_date(
    data: &mut DataMut,
    mac: [u8; 6],
    gateway: [u8; 6],
    payload: &[u8],
) -> anyhow::Result<()> {
    let mut buffer = data.cursor();
    buffer.set_pos(0);
    buffer.write(&mac)?;
    buffer.write(&gateway)?;
    buffer.write_all(payload)?;
    return Ok(());
}
