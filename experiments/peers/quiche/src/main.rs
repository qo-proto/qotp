// quiche-peer: one upload with quiche (CUBIC, HyStart++ and pacing, its defaults), for qotp-bench.
//
//	quiche-peer server ADDR            prints READY, serves until stdin ends, one connection at a time
//	quiche-peer client ADDR SECONDS    prints the bytes the server has received so far, one number per line
//
// The server sends that number back every 100 ms on the same stream, so data that
// only waits in the client's send buffer is not counted.
use std::{error::Error, io::ErrorKind, net::SocketAddr, net::UdpSocket, os::fd::AsRawFd, time::Duration, time::Instant};

const PACKET: usize = 1452; // largest UDP payload on a 1500-byte path, what quic-go and quinn end up with
const WINDOW: u64 = 16 << 20; // flow control never holds the transfer back
const STREAM: u64 = 0;
const REPORT: Duration = Duration::from_millis(100);

type Res<T> = Result<T, Box<dyn Error>>;

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => server(args[2].parse()?),
        Some("client") => client(args[2].parse()?, args[3].parse()?),
        _ => Err("usage: quiche-peer server ADDR | client ADDR SECONDS".into()),
    }
}

fn config() -> Res<quiche::Config> {
    let mut c = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    c.set_application_protos(&[b"qotp-bench"])?;
    c.set_max_idle_timeout(30_000);
    c.set_max_send_udp_payload_size(PACKET);
    c.set_max_recv_udp_payload_size(PACKET);
    c.set_initial_max_data(WINDOW);
    c.set_initial_max_stream_data_bidi_local(WINDOW);
    c.set_initial_max_stream_data_bidi_remote(WINDOW);
    c.set_initial_max_streams_bidi(1);
    Ok(c)
}

// socket has the buffers the other stacks ask for, too (the kernel caps them at rmem_max and wmem_max)
fn socket(addr: SocketAddr) -> Res<UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    s.set_recv_buffer_size(7 << 20)?;
    s.set_send_buffer_size(7 << 20)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    Ok(s.into())
}

fn id() -> quiche::ConnectionId<'static> {
    let mut b = [0; quiche::MAX_CONN_ID_LEN];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut b).unwrap();
    quiche::ConnectionId::from_vec(b.to_vec())
}

// wait returns when the socket has data or at the given time
fn wait(s: &UdpSocket, until: Instant) {
    let d = until.saturating_duration_since(Instant::now());
    let ts = libc::timespec { tv_sec: d.as_secs() as _, tv_nsec: d.subsec_nanos() as _ };
    let mut fd = libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    unsafe { libc::ppoll(&mut fd, 1, &ts, std::ptr::null()) };
}

// Link moves packets between a connection and its socket. quiche says when each
// packet may leave (its pacing), so one that is not due yet waits in out.
struct Link<'a> {
    socket: &'a UdpSocket,
    local: SocketAddr,
    out: [u8; PACKET],
    next: Option<(usize, quiche::SendInfo)>,
}

impl Link<'_> {
    fn receive(&self, conn: &mut quiche::Connection) -> Res<()> {
        let mut buf = [0; 2048];
        loop {
            match self.socket.recv_from(&mut buf) {
                // a packet of an earlier connection is not an error of this one
                Ok((n, from)) => drop(conn.recv(&mut buf[..n], quiche::RecvInfo { from, to: self.local })),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn send(&mut self, conn: &mut quiche::Connection) -> Res<()> {
        loop {
            if self.next.is_none() {
                match conn.send(&mut self.out) {
                    Ok(packet) => self.next = Some(packet),
                    Err(quiche::Error::Done) => return Ok(()),
                    Err(e) => return Err(e.into()),
                }
            }
            let (n, info) = self.next.unwrap();
            if info.at > Instant::now() {
                return Ok(());
            }
            match self.socket.send_to(&self.out[..n], info.to) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                _ => self.next = None,
            }
        }
    }

    // wait returns when a packet came, when one may leave, when a timer of the connection is due, or at the given time
    fn wait(&self, conn: &mut quiche::Connection, until: Instant) {
        let due = [Some(until), conn.timeout_instant(), self.next.map(|(_, info)| info.at)];
        wait(self.socket, due.into_iter().flatten().min().unwrap());
        if conn.timeout_instant().is_some_and(|t| t <= Instant::now()) {
            conn.on_timeout();
        }
    }
}

fn server(addr: SocketAddr) -> Res<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let path = std::env::temp_dir().join(format!("quiche-peer-{}.pem", std::process::id()));
    std::fs::write(&path, cert.cert.pem() + &cert.signing_key.serialize_pem())?;
    let mut config = config()?;
    config.load_cert_chain_from_pem_file(path.to_str().unwrap())?;
    config.load_priv_key_from_pem_file(path.to_str().unwrap())?;
    std::fs::remove_file(&path)?;
    let socket = socket(addr)?;
    println!("READY");
    std::thread::spawn(|| {
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        std::process::exit(0);
    });
    let mut buf = [0; 2048];
    loop {
        wait(&socket, Instant::now() + Duration::from_secs(1));
        let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
        match quiche::Header::from_slice(&mut buf[..n], quiche::MAX_CONN_ID_LEN) {
            Ok(h) if h.ty == quiche::Type::Initial => {}
            _ => continue,
        }
        let mut conn = quiche::accept(&id(), None, addr, from, &mut config)?;
        let _ = conn.recv(&mut buf[..n], quiche::RecvInfo { from, to: addr });
        if let Err(e) = serve(&socket, addr, &mut conn) {
            eprintln!("quiche: {e}");
        }
    }
}

fn serve(socket: &UdpSocket, local: SocketAddr, conn: &mut quiche::Connection) -> Res<()> {
    let mut link = Link { socket, local, out: [0; PACKET], next: None };
    let (mut got, mut report, mut data) = (0u64, Instant::now(), vec![0; 256 << 10]);
    while !conn.is_closed() {
        while let Ok((n, _)) = conn.stream_recv(STREAM, &mut data) {
            got += n as u64;
        }
        // not in parts: the client reads 8 bytes at a time
        if got > 0 && report <= Instant::now() && conn.stream_capacity(STREAM)? >= 8 {
            conn.stream_send(STREAM, &got.to_le_bytes(), false)?;
            report = Instant::now() + REPORT;
        }
        link.send(conn)?;
        link.wait(conn, report.max(Instant::now() + Duration::from_millis(1)));
        link.receive(conn)?;
    }
    Ok(())
}

fn client(addr: SocketAddr, seconds: f64) -> Res<()> {
    let end = Instant::now() + Duration::from_secs_f64(seconds);
    let mut config = config()?;
    config.verify_peer(false);
    let socket = socket("0.0.0.0:0".parse()?)?;
    socket.connect(addr)?; // to learn the local address
    let local = socket.local_addr()?;
    let mut conn = quiche::connect(Some("localhost"), &id(), local, addr, &mut config)?;
    let mut link = Link { socket: &socket, local, out: [0; PACKET], next: None };
    let (filler, mut reports, mut data) = (vec![0x5a; 256 << 10], vec![], [0; 1024]);
    while Instant::now() < end {
        if conn.is_closed() {
            return Err("the connection was closed".into());
        }
        if conn.is_established() {
            while matches!(conn.stream_send(STREAM, &filler, false), Ok(n) if n > 0) {}
        }
        while let Ok((n, _)) = conn.stream_recv(STREAM, &mut data) {
            reports.extend_from_slice(&data[..n]);
        }
        while reports.len() >= 8 {
            println!("{}", u64::from_le_bytes(reports[..8].try_into()?));
            reports.drain(..8);
        }
        link.send(&mut conn)?;
        link.wait(&mut conn, end);
        link.receive(&mut conn)?;
    }
    let _ = conn.close(true, 0, b"");
    link.next = None;
    link.send(&mut conn)
}
