use crate::transport::Transport;
use anyhow::Result;
use aya::{
    Ebpf,
    maps::{LpmTrie, MapError, lpm_trie::Key},
};
use bytes::Bytes;
use kanal::Sender;
use log::{error, info, warn};
use maxminddb::geoip2::{self};
use network_types::eth::{EthHdr, EtherType};
use network_types::ip::Ipv4Hdr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

struct LPMTrie(LpmTrie<aya::maps::MapData, u32, u8>);

impl LPMTrie {
    fn new(ebpf: &mut Ebpf, name: &str) -> Result<Self> {
        let map = match ebpf.take_map(name) {
            Some(v) => v,
            None => return Err(anyhow::anyhow!("LPM Trie {} not found", name)),
        };
        return Ok(LPMTrie(LpmTrie::try_from(map)?));
    }

    fn insert(&mut self, prefix_len: u32, ipnet: u32) {
        match self.0.insert(&Key::new(prefix_len, ipnet.to_be()), 0, 0) {
            Ok(_) => {}
            Err(MapError::OutOfBounds { index, max_entries }) => {
                warn!(
                    "lpm trie insert out of bound index: {} max_entries: {},need clean",
                    index, max_entries
                );
                // TODO: clean all route
            }
            Err(err) => {
                error!("lpm trie insert error {}", err);
            }
        }
    }
}

struct GeoLite {
    db: maxminddb::Reader<&'static [u8]>,
}

impl GeoLite {
    fn new() -> Result<Self> {
        let db = maxminddb::Reader::from_source(
            include_bytes!("../../forward/GeoLite2-Country.mmdb").as_slice(),
        )?;
        return Ok(Self { db });
    }

    #[allow(unused)]
    fn is_china(&self, address: IpAddr) -> Option<(IpAddr, u32)> {
        if let Some((iso, address, prefix)) = self.iso_code_ipnet(address)
            && iso == "CN"
        {
            return Some((address, prefix));
        }
        return None;
    }

    #[inline]
    fn iso_code_ipnet(&self, address: IpAddr) -> Option<(String, IpAddr, u32)> {
        if let Some((iso, prefix)) = self.iso_code(address) {
            match address {
                IpAddr::V4(v4) => {
                    return Some((
                        iso,
                        IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits() & (!0u32 << (32 - prefix)))),
                        prefix as u32,
                    ));
                }
                IpAddr::V6(v6) => {
                    return Some((
                        iso,
                        IpAddr::V6(Ipv6Addr::from_bits(
                            v6.to_bits() & ((!0u128) << (128 - prefix)),
                        )),
                        prefix as u32,
                    ));
                }
            }
        }
        return None;
    }

    #[inline]
    fn iso_code(&self, address: IpAddr) -> Option<(String, usize)> {
        if let Ok((country, prefix)) = self.db.lookup_prefix::<geoip2::Country>(address) {
            match country {
                Some(country) => {
                    if let Some(ct) = country.country
                        && ct.iso_code.is_some()
                    {
                        return Some((ct.iso_code.unwrap_or_default().to_string(), prefix));
                    }

                    if let Some(ref ct) = country.registered_country
                        && ct.iso_code.is_some()
                    {
                        return Some((ct.iso_code.unwrap_or_default().to_string(), prefix));
                    }

                    if let Some(ref ct) = country.represented_country
                        && ct.iso_code.is_some()
                    {
                        return Some((ct.iso_code.unwrap_or_default().to_string(), prefix));
                    }
                }
                None => return None,
            }
        }
        return None;
    }
}

pub struct PacketHandler<T: Transport> {
    geo: GeoLite,
    lpm: LPMTrie,
    local: Sender<Bytes>,
    transport: T,
}

impl<T: Transport> PacketHandler<T> {
    pub fn new(ebpf: &mut Ebpf, name: &str, local: Sender<Bytes>, transport: T) -> Result<Self> {
        let handler = PacketHandler {
            geo: GeoLite::new().unwrap(),
            lpm: LPMTrie::new(ebpf, name)?,
            local,
            transport,
        };
        return Ok(handler);
    }

    pub fn forward(&mut self, pkts: &[Bytes]) {
        for pkt in pkts.iter() {
            let size = pkt.len();
            let ethe = unsafe { &*(pkt.as_ptr() as *const EthHdr) };
            match ethe.ether_type {
                EtherType::Ipv4 => {
                    if size < EthHdr::LEN + Ipv4Hdr::LEN {
                        continue;
                    }

                    let ipv4 = unsafe { &*(pkt[EthHdr::LEN..].as_ptr() as *const Ipv4Hdr) };
                    let dest = ipv4.dst_addr();
                    if let Some((country, address, prefix)) =
                        self.geo.iso_code_ipnet(IpAddr::V4(dest))
                    {
                        if country == "CN" {
                            if let IpAddr::V4(v4) = address {
                                self.lpm.insert(prefix, v4.to_bits());
                                info!("insert china ipnet {}/{}", v4, prefix);
                            }

                            // 如果是国内的地址段将数据包再次写回本地网卡的网关
                            if let Err(err) = self.local.try_send(pkt.to_owned()) {
                                log::error!("send cn pkt to local error {}", err);
                            }
                        } else {
                            log::debug!("{} is to {} packet", dest, country);
                            self.transport.transport(&country, &address, pkt.to_owned());
                        }
                    }
                }
                // EtherType::Ipv6 => {
                //     if size < EthHdr::LEN + Ipv6Hdr::LEN {
                //         return;
                //     }
                //     let _ipv6 = (&payload[EthHdr::LEN..]).as_ptr() as *const Ipv6Hdr;
                // }
                _ => {}
            }
        }
    }
}
