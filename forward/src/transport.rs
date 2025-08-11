use anyhow::{Result, anyhow};
use bytes::Bytes;
use kanal::Sender;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering::SeqCst;
use std::{net::IpAddr, sync::atomic::AtomicU64};

pub trait Transport {
    fn transport(&self, _country: &str, _address: &IpAddr, _data: Bytes) {}
}

pub struct TransportCountry {}

impl Transport for TransportCountry {
    fn transport(&self, _country: &str, _address: &IpAddr, _data: Bytes) {}
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TransportAddressConfig {
    pub name: String,
    pub routes: Vec<String>,
    pub server: crate::quic::Config,
}

pub struct TransportAddress {
    drop_pkts: AtomicU64,
    drop_size: AtomicU64,
    send_pkts: AtomicU64,
    send_size: AtomicU64,
    sender: Vec<kanal::Sender<Bytes>>,
    table: ip_network_table::IpNetworkTable<usize>,
}

impl TransportAddress {
    pub fn new(peers: Vec<TransportAddressConfig>, send: Sender<Bytes>) -> Result<Self> {
        if peers.is_empty() {
            return Err(anyhow!("peers can not empty"));
        }

        let mut ta = Self {
            drop_pkts: AtomicU64::new(0),
            drop_size: AtomicU64::new(0),
            send_pkts: AtomicU64::new(0),
            send_size: AtomicU64::new(0),
            sender: Vec::with_capacity(peers.len()),
            table: ip_network_table::IpNetworkTable::new(),
        };

        for peer in peers {
            let connector: crate::quic::Connector = peer.server.clone().try_into()?;
            let (tx, rx) = kanal::bounded(1000);
            let sender = send.clone();
            tokio::spawn(async move {
                connector.backrun(rx, sender).await;
            });
            ta.sender.push(tx);
        }
        return Ok(ta);
    }
}

impl Transport for TransportAddress {
    fn transport(&self, _country: &str, address: &IpAddr, data: Bytes) {
        let size = data.len();
        let ret = match address {
            IpAddr::V4(v4) => self.sender[self
                .table
                .longest_match_ipv4(*v4)
                .map(|sender| *sender.1)
                .unwrap_or_default()]
            .try_send(data)
            .is_ok(),

            IpAddr::V6(v6) => self.sender[self
                .table
                .longest_match_ipv6(*v6)
                .map(|sender| *sender.1)
                .unwrap_or_default()]
            .try_send(data)
            .is_ok(),
        };
        if ret {
            self.send_pkts.fetch_add(1, SeqCst);
            self.send_size.fetch_add(size as u64, SeqCst);
        } else {
            self.drop_pkts.fetch_add(1, SeqCst);
            self.drop_size.fetch_add(size as u64, SeqCst);
        }
    }
}
