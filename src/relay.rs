use crate::{config::Config, dns, logging::Logger};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{SocketAddr, SocketAddrV4, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub struct Relay {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    pub address: SocketAddr,
}

fn log(logger: &Logger, text: String) {
    logger.write(&text);
}

impl Relay {
    pub fn start(config: Config, logger: Logger) -> Result<Self, String> {
        config.validate()?;
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| e.to_string())?;
        socket.set_reuse_address(true).map_err(|e| e.to_string())?;
        socket.bind(&SocketAddrV4::new(config.listen, config.port).into()).map_err(|e| {
            if e.kind() == io::ErrorKind::AddrNotAvailable {
                format!("Turn on Windows Mobile Hotspot, then try again. AvtoSoft needs the hotspot adapter at {}. Details: {e}", config.listen)
            } else {
                format!("Cannot start DNS on {}:{}. Close any other DNS relay and check that Windows Mobile Hotspot is enabled, then try again. Details: {e}", config.listen, config.port)
            }
        })?;
        let socket: UdpSocket = socket.into();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|e| e.to_string())?;
        let address = socket.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let handle = thread::Builder::new().name("dns-relay".into()).spawn(move || {
            log(&logger, format!("Listening on {address}"));
            let mut buffer = [0u8; 65535];
            // A bounded worker set prevents clients from exhausting threads or memory.
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !cancel.load(Ordering::Relaxed) {
                workers.retain_mut(|worker| !worker.is_finished());
                let (len, client) = match socket.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset) => continue,
                    Err(e) => { log(&logger, format!("Receive error: {e}")); continue; }
                };
                let packet = &buffer[..len];
                let Some(q) = dns::parse_question(packet) else { log(&logger, format!("{client}: malformed packet dropped ({len} bytes)")); continue; };
                let target = config.records.get(&q.name).copied();
                let prefix = format!("{client} {} (type {})", q.name, q.kind);
                if q.kind == 255 || target.is_some() {
                    let ip = if q.kind == 1 { target } else { None };
                    let action = if q.kind == 255 { "REFUSED".into() } else if let Some(ip) = ip { format!("ANSWERING {ip}") } else { "NODATA".into() };
                    log(&logger, format!("{prefix} -> {action}"));
                    if let Err(e) = socket.send_to(&dns::response(packet, &q, ip), client) { log(&logger, format!("{prefix}: send error: {e}")); }
                    continue;
                }
                if workers.len() >= 32 { log(&logger, format!("{prefix}: busy, dropped")); continue; }
                let reply_socket = match socket.try_clone() { Ok(s) => s, Err(e) => { log(&logger, format!("Socket error: {e}")); continue; } };
                let data = packet.to_vec();
                let worker_logger = logger.clone(); let cancel = cancel.clone(); let config = config.clone();
                let result = thread::Builder::new().name("dns-upstream".into()).spawn(move || {
                    log(&worker_logger, format!("{prefix} -> forwarding"));
                    let result = (|| -> io::Result<()> {
                        let upstream = UdpSocket::bind("0.0.0.0:0")?;
                        upstream.connect(SocketAddrV4::new(config.upstream, config.upstream_port))?;
                        upstream.set_read_timeout(Some(Duration::from_millis(50)))?;
                        upstream.send(&data)?;
                        let deadline = Instant::now() + config.timeout();
                        let mut response = [0u8; 65535];
                        while !cancel.load(Ordering::Relaxed) {
                            if Instant::now() >= deadline { return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream timeout")); }
                            match upstream.recv(&mut response) {
                                Ok(n) => {
                                    if n < 12 || response[..2] != data[..2] || response[2] & 0x80 == 0 { continue; }
                                    if n > 512 { log(&worker_logger, format!("{prefix}: oversized upstream reply dropped ({n} bytes)")); return Ok(()); }
                                    reply_socket.send_to(&response[..n], client)?;
                                    log(&worker_logger, format!("{prefix}: upstream reply relayed ({n} bytes)"));
                                    return Ok(());
                                }
                                Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset) => continue,
                                Err(e) => return Err(e),
                            }
                        }
                        Ok(())
                    })();
                    if let Err(e) = result { log(&worker_logger, format!("{prefix}: {e}")); }
                });
                match result { Ok(worker) => workers.push(worker), Err(e) => log(&logger, format!("Cannot start upstream worker: {e}")) }
            }
            for worker in workers { let _ = worker.join(); }
            log(&logger, "Relay stopped".into());
        }).map_err(|e| e.to_string())?;
        Ok(Self {
            stop,
            thread: Some(handle),
            address,
        })
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}
