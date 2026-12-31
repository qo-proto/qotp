// quinn-peer: one upload with quinn (CUBIC, its default), for qotp-bench.
//
//	quinn-peer server ADDR            prints READY, serves until stdin ends
//	quinn-peer client ADDR SECONDS    prints the bytes the server has received so far, one number per line
//
// The server sends that number back every 100 ms on the same stream, so data that
// only waits in the client's send buffer is not counted.
#![allow(deprecated)] // rustls would rather have a provider with post-quantum keys; a benchmark does not need them

use std::{error::Error, net::SocketAddr, sync::Arc, time::Duration};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::time::Instant;

const ALPN: &[u8] = b"qotp-bench";
const WINDOW: u32 = 16 << 20; // flow control never holds the transfer back

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[tokio::main]
async fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => server(args[2].parse()?).await,
        Some("client") => client(args[2].parse()?, args[3].parse()?).await,
        _ => Err("usage: quinn-peer server ADDR | client ADDR SECONDS".into()),
    }
}

fn transport() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.stream_receive_window(WINDOW.into()).receive_window(WINDOW.into()).send_window(WINDOW.into());
    Arc::new(t)
}

// socket has the buffers the other stacks ask for, too (the kernel caps them at rmem_max and wmem_max)
fn socket(addr: SocketAddr) -> Res<std::net::UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    s.set_recv_buffer_size(7 << 20)?;
    s.set_send_buffer_size(7 << 20)?;
    s.bind(&addr.into())?;
    Ok(s.into())
}

async fn server(addr: SocketAddr) -> Res<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(vec![cert.cert.into()], key.into())?;
    tls.alpn_protocols = vec![ALPN.into()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(transport());
    let endpoint = quinn::Endpoint::new(Default::default(), Some(config), socket(addr)?, Arc::new(quinn::TokioRuntime))?;
    println!("READY");
    std::thread::spawn(|| {
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        std::process::exit(0);
    });
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let conn = incoming.await?;
            let (mut send, mut recv) = conn.accept_bi().await?;
            let (mut got, mut report) = (0u64, tokio::time::interval(Duration::from_millis(100)));
            loop {
                tokio::select! {
                    chunk = recv.read_chunk(usize::MAX, true) => match chunk? {
                        Some(c) => got += c.bytes.len() as u64,
                        None => return Res::Ok(()),
                    },
                    _ = report.tick() => send.write_all(&got.to_le_bytes()).await?,
                }
            }
        });
    }
    Ok(())
}

async fn client(addr: SocketAddr, seconds: f64) -> Res<()> {
    let mut tls = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(AnyCert)).with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.into()];
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport());
    let any: SocketAddr = "0.0.0.0:0".parse()?;
    let endpoint = quinn::Endpoint::new(Default::default(), None, socket(any)?, Arc::new(quinn::TokioRuntime))?;
    let end = Instant::now() + Duration::from_secs_f64(seconds);
    let conn = endpoint.connect_with(config, addr, "localhost")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    tokio::spawn(async move {
        let mut n = [0; 8];
        while recv.read_exact(&mut n).await.is_ok() {
            println!("{}", u64::from_le_bytes(n));
        }
    });
    let filler = vec![0x5a; 256 << 10];
    let _ = tokio::time::timeout_at(end, async { while send.write_all(&filler).await.is_ok() {} }).await;
    conn.close(0u32.into(), b"");
    endpoint.wait_idle().await;
    Ok(())
}

// AnyCert accepts the server's throwaway certificate: this measures the transport, not the PKI
#[derive(Debug)]
struct AnyCert;

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}
