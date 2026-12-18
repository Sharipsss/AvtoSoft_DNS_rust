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
            let mut last_report = Instant::now();
            let mut received = 0u64;
            let mut client_queries = 0u64;
            let mut static_answers = 0u64;
            while !cancel.load(Ordering::Relaxed) {
                if cfg!(debug_assertions) && last_report.elapsed() >= Duration::from_secs(15) {
                    log(&logger, format!("DNS traffic totals: received={received}; other_device_queries={client_queries}; static_answers={static_answers}"));
                    last_report = Instant::now();
                }
                workers.retain_mut(|worker| !worker.is_finished());
                let (len, client) = match socket.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset) => continue,
                    Err(e) => { log(&logger, format!("Receive error: {e}")); continue; }
                };
                let started = Instant::now();
                received += 1;
                if client.ip() != address.ip() { client_queries += 1; }
                let packet = &buffer[..len];
                let Some(q) = dns::parse_question(packet) else { log(&logger, format!("{client}: malformed packet dropped ({len} bytes)")); continue; };
                let target = config.records.get(&q.name).copied();
                let prefix = format!("{client} {} (type {})", q.name, q.kind);
                if q.kind == 255 || target.is_some() {
                    let ip = if q.kind == 1 { target } else { None };
                    let action = if q.kind == 255 { "REFUSED".into() } else if let Some(ip) = ip { format!("ANSWERING {ip}") } else { "NODATA".into() };
                    match socket.send_to(&dns::response(packet, &q, ip), client) {
                        Ok(n) => {
                            static_answers += 1;
                            log(&logger, format!("{prefix} -> {action}; sent={n} bytes; processing_us={}", started.elapsed().as_micros()));
                        }
                        Err(e) => log(&logger, format!("{prefix}: send error: {e}")),
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn static_answers_do_not_wait_for_an_unresponsive_upstream() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut config = Config::embedded().unwrap();
        config.listen = Ipv4Addr::LOCALHOST;
        config.port = 0;
        config.upstream = Ipv4Addr::LOCALHOST;
        config.upstream_port = upstream.local_addr().unwrap().port();
        config.timeout_seconds = 3.0;
        let relay = Relay::start(config, Logger::disabled()).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(relay.address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        // nslookup's preliminary reverse-name query is forwarded, but receives no answer.
        let reverse = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x011\x03137\x03168\x03192\x07in-addr\x04arpa\x00\x00\x0c\x00\x01";
        client.send(reverse).unwrap();
        let mut buffer = [0u8; 512];
        upstream
            .recv(&mut buffer)
            .expect("reverse query did not reach upstream");
        let mut request = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0aoneoss-ecu\x05geely\x03com\x00\x00\x01\x00\x01".to_vec();
        let mut maximum = Duration::ZERO;
        for id in 0u16..50 {
            request[..2].copy_from_slice(&id.to_be_bytes());
            let started = Instant::now();
            client.send(&request).unwrap();
            let n = client
                .recv(&mut buffer)
                .expect("static answer waited for upstream timeout");
            maximum = maximum.max(started.elapsed());
            assert_eq!(&buffer[..2], &request[..2]);
            assert_eq!(&buffer[n - 4..n], &[78, 140, 252, 109]);
        }
        eprintln!(
            "50 static DNS requests while PTR upstream is unresponsive: max round-trip {maximum:?}"
        );
        assert!(maximum < Duration::from_secs(1));
        drop(relay);
    }
}
