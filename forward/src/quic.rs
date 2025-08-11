use anyhow::Result;
use bytes::{Buf, Bytes, BytesMut};
use futures::AsyncReadExt;
use kanal::{Receiver, Sender};
use s2n_quic::stream::{ReceiveStream, SendStream};
use s2n_quic::{Client, Connection, client::Connect, provider::tls, stream::BidirectionalStream};
use s2n_tls::callbacks::VerifyHostNameCallback;
use serde::{Deserialize, Serialize};
use std::time::SystemTime;
use std::{net::SocketAddr, path::Path, time::Duration};

const MTU: usize = 1600;

#[derive(Debug, Clone, Deserialize, Serialize, clap::Args)]
pub struct Config {
    #[arg(short = 'B', long, default_value = "127.0.0.1:443")]
    pub address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    #[arg(short = 'C', long, default_value = "")]
    pub ca: String,
    #[arg(short, long, default_value = "")]
    pub crt: String,
    #[arg(short, long, default_value = "")]
    pub key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    #[arg(short, long, default_value = "")]
    pub server_name: String,
}

#[inline]
fn wrap_data(data: Bytes) -> Bytes {
    let mut data = BytesMut::from(data);
    let size = data.len() as u16 - 14;
    data[12..14].copy_from_slice(&size.to_be_bytes());
    data.advance(12);
    return data.freeze();
}

async fn recv_wait(tag: String, recv: Receiver<Bytes>, mut send: SendStream) {
    const ETH_LEN: usize = 14;

    let recv = recv.as_async();
    loop {
        match recv.recv().await {
            Ok(data) => {
                if data.len() <= ETH_LEN {
                    continue;
                }
                let mut datas: Vec<Bytes> = Vec::new();
                datas.push(wrap_data(data));
                while let Ok(Some(data)) = recv.try_recv_realtime() {
                    if data.len() <= ETH_LEN {
                        continue;
                    }
                    datas.push(wrap_data(data));
                }
                if let Err(err) = send.send_vectored(&mut datas).await {
                    log::error!("quic stream send data error {}", err);
                    break;
                }
            }
            Err(err) => {
                log::error!("quic recv from local error {}, exit transport {tag}", err,);
                break;
            }
        }
    }
    send.close().await.unwrap_or_default();
}

async fn send_wait(tag: String, local_tx: Sender<Bytes>, mut recv: ReceiveStream) {
    const OFFSET: usize = 2;
    const ETH_LEN: usize = 14;

    loop {
        let mut buffer = BytesMut::zeroed(MTU);
        if let Err(err) = recv.read_exact(&mut buffer[..OFFSET]).await {
            log::error!("quic read header error {}, exit transport {tag}", err);
            break;
        }

        let size = u16::from_be_bytes(buffer[..OFFSET].try_into().expect("")) as usize;
        if size > MTU || size <= OFFSET {
            log::error!("quic read header to long or short {size}, exit transport {tag}",);
            break;
        }

        if let Err(err) = recv.read_exact(&mut buffer[ETH_LEN..ETH_LEN + size]).await {
            log::error!("quic read body error {}, exit transport {tag}", err,);
            break;
        }

        buffer[12] = 0x08;
        buffer[13] = 0x00;
        buffer.truncate(ETH_LEN + size);

        if let Err(err) = local_tx.try_send(buffer.into()) {
            log::error!("quic send to local error {}, exit transport {tag}", err,);
            break;
        }
    }

    recv.stop_sending(255u8.into()).unwrap_or_default();
}

struct SkipVerifyName {}

impl VerifyHostNameCallback for SkipVerifyName {
    fn verify_host_name(&self, host_name: &str) -> bool {
        log::info!("server host name {host_name}");
        return true;
    }
}

pub struct Connector {
    client: Client,
    connect: Connect,
}

impl TryInto<Connector> for Config {
    type Error = anyhow::Error;
    fn try_into(self) -> Result<Connector, Self::Error> {
        let mut tls = tls::default::Client::builder()
            .with_application_protocols(["h3"])?
            .with_key_logging()?
            .with_verify_host_name_callback(SkipVerifyName {})?
            .with_client_identity(Path::new(&self.crt), Path::new(&self.key))?;

        if !self.ca.is_empty() {
            tls = tls.with_certificate(Path::new(&self.ca))?;
        }
        let client = s2n_quic::client::Builder::default()
            .with_tls(tls.build()?)?
            .with_io("0.0.0.0:0")?
            .start()?;

        return Ok(Connector {
            client,
            connect: Connect::new(self.address.parse::<SocketAddr>()?)
                .with_server_name(self.server_name),
        });
    }
}

macro_rules! handle_error {
    ($err: expr, $secs: expr) => {
        log::error!("quic connect server error {}", $err);
        tokio::time::sleep(Duration::from_secs($secs)).await;
        if $secs < 5 {
            $secs += 1;
        }
    };
}

impl Connector {
    pub async fn connect(&self) -> (Connection, BidirectionalStream) {
        let mut secs = 1;
        loop {
            log::info!("quic connect {}", self.connect.to_string());
            let mut conn = match self
                .client
                .connect(self.connect.clone().with_server_name("*.hyper.com"))
                .await
            {
                Ok(conn) => conn,
                Err(err) => {
                    handle_error!(err, secs);
                    continue;
                }
            };

            conn.keep_alive(true).unwrap_or_default();

            match conn.open_bidirectional_stream().await {
                Ok(stream) => return (conn, stream),
                Err(err) => {
                    handle_error!(err, secs);
                    continue;
                }
            }
        }
    }
    pub async fn backrun(&self, recv: Receiver<Bytes>, local_tx: Sender<Bytes>) {
        let duration = Duration::from_secs(3);
        let mut last_connect = SystemTime::now()
            .checked_sub(Duration::from_secs(30))
            .unwrap();

        loop {
            if let Ok(since) = SystemTime::now().duration_since(last_connect)
                && since < duration
            {
                // 防止错误频繁重链接
                tokio::time::sleep(duration).await;
            }

            let stream = self.connect().await;

            last_connect = SystemTime::now();

            let (stream_recv, stream_send) = stream.1.split();

            tokio::select! {
                _ = recv_wait(self.connect.to_string(), recv.clone(), stream_send) => {},
                _ = send_wait(self.connect.to_string(), local_tx.clone(), stream_recv) => {}
            }

            stream.0.close(10000u32.into());
            log::debug!("connect {} closed", self.connect.to_string())
        }
    }
}

#[tokio::test]
async fn test_dail() {
    use futures::{AsyncReadExt, AsyncWriteExt};
    env_logger::init();
    let cfg = Config {
        address: "127.0.0.1:17890".to_string(),
        ca: "/data/code/forward/cert/ca.crt".to_string(),
        crt: "/data/code/forward/cert/agent.crt".to_string(),
        key: "/data/code/forward/cert/agent.key".to_string(),
        server_name: "*.hyper.com".to_string(),
    };

    let connector: Connector = cfg.try_into().unwrap();
    let (_conn, mut stream) = connector.connect().await;

    stream.write(&[0, 1, 1]).await.expect("send error ");

    let mut buffer = BytesMut::zeroed(2048);
    stream.read_exact(&mut buffer[..2]).await.unwrap();

    let size = 2 + u16::from_be_bytes(buffer[..2].try_into().unwrap()) as usize;

    stream.read_exact(&mut buffer[2..size]).await.unwrap();

    buffer.truncate(size);
    println!("{:?}", buffer.as_ptr());
    let b: Bytes = buffer.into();
    println!("{:?}", b.as_ptr());
}
