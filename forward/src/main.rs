mod device;
mod handle;
mod quic;
mod transport;

use crate::quic::Config;
use clap::Parser;
use log::debug;

#[derive(Debug, Parser)]
#[command(version=env!("CARGO_PKG_VERSION"), about , long_about = None)]
struct Opt {
    #[clap(short, long, default_value = "ens33")]
    iface: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt: Opt = Opt::parse();

    env_logger::init();

    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };

    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    let peers = vec![crate::transport::TransportAddressConfig {
        name: "hongkang".to_string(),
        routes: vec![],
        server: Config {
            address: "43.155.179.87:17895".to_string(),
            ca: "/data/code/forward/cert/ca.crt".to_string(),
            crt: "/data/code/forward/cert/agent.crt".to_string(),
            key: "/data/code/forward/cert/agent.key".to_string(),
            server_name: "server.hyper.com".to_string(),
        },
    }];

    let raw = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/forward"));
    crate::device::Device::new(
        &opt.iface,
        "network_forward",
        "network_packets",
        "network_ipnets",
        raw,
        peers,
    )
    .await?;

    return Ok(());
}
