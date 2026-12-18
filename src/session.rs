//! Owns the network transaction on one worker thread, including rollback.
use crate::{config::Config, dns, logging::Logger, relay::Relay};
use std::{
    net::{SocketAddrV4, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub enum Event {
    Progress(String),
    Ready(String),
    Restoring,
    Finished(Result<(), String>),
}

pub(crate) struct Status {
    events: Sender<Event>,
    logger: Logger,
}

impl Status {
    #[cfg(windows)]
    pub(crate) fn diagnostic(&self, message: &str) {
        self.logger.write(message);
    }

    pub(crate) fn send(&self, event: Event) -> Result<(), mpsc::SendError<Event>> {
        match &event {
            Event::Progress(message) => self.logger.write(message),
            Event::Restoring => self.logger.write("Restoring network..."),
            Event::Finished(Err(error)) => self.logger.write(error),
            Event::Finished(Ok(())) => self.logger.write("Network session finished"),
            // Ready contains the hotspot password; never write it to diagnostics.
            Event::Ready(_) => self.logger.write("DNS ready; hotspot credentials omitted"),
        }
        self.events.send(event)
    }
}

pub(crate) fn status_channel(logger: Logger) -> (Status, Receiver<Event>) {
    let (events, receiver) = mpsc::channel();
    (Status { events, logger }, receiver)
}

pub(crate) trait NetworkBackend {
    fn prepare(
        &mut self,
        config: &Config,
        progress: &Status,
        stop: &AtomicBool,
    ) -> Result<String, String>;
    fn healthy(&self) -> Result<(), String>;
    fn restore(&mut self) -> Result<(), String>;
}

pub struct Task {
    pub events: Receiver<Event>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Task {
    pub fn start(config: Config, logs: Logger) -> Result<Self, String> {
        let (tx, events) = status_channel(logs.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let worker = thread::Builder::new()
            .name("hotspot-session".into())
            .spawn(move || {
                if cancel.load(Ordering::Relaxed) {
                    let _ = tx.send(Event::Finished(Ok(())));
                    return;
                }
                let outcome = match crate::platform::create() {
                    Ok(mut backend) => run(backend.as_mut(), config, &tx, logs, &cancel),
                    Err(error) => Err(error),
                };
                let _ = tx.send(Event::Finished(outcome));
            })
            .map_err(|e| format!("Cannot start network setup: {e}"))?;
        Ok(Self {
            events,
            stop,
            worker: Some(worker),
        })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(
    backend: &mut dyn NetworkBackend,
    config: Config,
    events: &Status,
    logs: Logger,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut result = (|| {
        config.validate()?;
        let info = backend.prepare(&config, events, stop)?;
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let _ = events.send(Event::Progress("Starting DNS relay...".into()));
        crate::platform::log_network_state(&logs, &config, "Before relay bind");
        let relay = Relay::start(config.clone(), logs.clone()).inspect_err(|_| {
            crate::platform::log_network_state(&logs, &config, "Relay bind failed");
        })?;
        crate::platform::log_network_state(&logs, &config, "After relay bind");
        verify_dns(&config, relay.address.port(), stop, &logs).inspect_err(|_| {
            // Capture owners before dropping the relay or restoring the hotspot.
            crate::platform::log_network_state(&logs, &config, "DNS readiness failed");
        })?;
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let _ = events.send(Event::Ready(info));
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
            backend.healthy()?;
        }
        // Relay drops before firewall/hotspot restoration below.
        drop(relay);
        Ok(())
    })();
    if stop.load(Ordering::Relaxed)
        && result
            .as_ref()
            .is_err_and(|error| error == "Setup cancelled")
    {
        result = Ok(());
    }
    let _ = events.send(Event::Restoring);
    let cleanup = backend.restore();
    match (result, cleanup) {
        (Ok(()), restored) => restored,
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(cleanup)) => Err(format!("{error}\nNetwork cleanup: {cleanup}")),
    }
}

fn verify_dns(
    config: &Config,
    port: u16,
    stop: &AtomicBool,
    logger: &Logger,
) -> Result<(), String> {
    let (name, ip) = config
        .records
        .first_key_value()
        .ok_or("No static DNS records configured")?;
    let mut request = vec![0xa7, 0x51, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        request.push(label.len() as u8);
        request.extend_from_slice(label.as_bytes());
    }
    request.extend_from_slice(&[0, 0, 1, 0, 1]);
    let question = dns::parse_question(&request).ok_or("Cannot build DNS readiness probe")?;
    let expected = dns::response(&request, &question, Some(*ip));
    let client = UdpSocket::bind(SocketAddrV4::new(config.listen, 0)).map_err(|e| e.to_string())?;
    client
        .connect(SocketAddrV4::new(config.listen, port))
        .map_err(|e| e.to_string())?;
    client
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| e.to_string())?;
    logger.write(&format!(
        "DNS readiness probe: source={:?}; destination={}:{}; query={name}; expected={ip}",
        client.local_addr(),
        config.listen,
        port
    ));
    let mut reply = [0; 1024];
    for attempt in 1..=8 {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        client.send(&request).map_err(|e| e.to_string())?;
        match client.recv(&mut reply) {
            Ok(n) if reply[..n] == expected => {
                logger.write("DNS readiness probe passed");
                return Ok(());
            }
            Ok(n) => logger.write(&format!(
                "DNS readiness attempt {attempt}: unexpected reply, {n} bytes, header={:02x?}",
                &reply[..n.min(12)]
            )),
            Err(error) => logger.write(&format!(
                "DNS readiness attempt {attempt}: {error}; OS error={:?}",
                error.raw_os_error()
            )),
        }
    }
    Err("Windows did not route the DNS readiness query to AvtoSoft. Another DNS service may own port 53; setup was rolled back.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Ipv4Addr, sync::Mutex};
    struct Fake {
        calls: Arc<Mutex<Vec<&'static str>>>,
        fail: bool,
        expected_bind: Option<SocketAddrV4>,
    }
    impl NetworkBackend for Fake {
        fn prepare(&mut self, _: &Config, _: &Status, _: &AtomicBool) -> Result<String, String> {
            self.calls.lock().unwrap().push("prepare");
            if self.fail {
                Err("partial setup failed".into())
            } else {
                Ok("Test hotspot".into())
            }
        }
        fn healthy(&self) -> Result<(), String> {
            Ok(())
        }
        fn restore(&mut self) -> Result<(), String> {
            if let Some(address) = self.expected_bind {
                UdpSocket::bind(address)
                    .expect("relay must release its socket before network restoration");
            }
            self.calls.lock().unwrap().push("restore");
            Ok(())
        }
    }
    #[test]
    fn partial_setup_failure_always_restores_network() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut fake = Fake {
            calls: calls.clone(),
            fail: true,
            expected_bind: None,
        };
        let (events, rx) = status_channel(Logger::disabled());
        let logs = Logger::disabled();
        assert!(
            run(
                &mut fake,
                Config::default(),
                &events,
                logs,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(*calls.lock().unwrap(), ["prepare", "restore"]);
        assert!(!rx.try_iter().any(|event| matches!(event, Event::Ready(_))));
    }
    #[test]
    fn ready_requires_dns_probe_and_stop_releases_socket_before_restoring() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let history = calls.clone();
        let (events, rx) = status_channel(Logger::disabled());
        let logs = Logger::disabled();
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let reservation = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let mut config = Config {
            listen: Ipv4Addr::LOCALHOST,
            port,
            ..Config::default()
        };
        config
            .records
            .insert("probe.test".into(), Ipv4Addr::new(203, 0, 113, 1));
        let worker = thread::spawn(move || {
            run(
                &mut Fake {
                    calls,
                    fail: false,
                    expected_bind: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
                },
                config,
                &events,
                logs,
                &cancel,
            )
        });
        loop {
            if matches!(
                rx.recv_timeout(Duration::from_secs(3)).unwrap(),
                Event::Ready(_)
            ) {
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap().unwrap();
        assert_eq!(*history.lock().unwrap(), ["prepare", "restore"]);
    }

    #[test]
    fn cancelled_setup_never_announces_ready() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut fake = Fake {
            calls: calls.clone(),
            fail: false,
            expected_bind: None,
        };
        let (events, rx) = status_channel(Logger::disabled());
        let logs = Logger::disabled();
        run(
            &mut fake,
            Config::default(),
            &events,
            logs,
            &AtomicBool::new(true),
        )
        .unwrap();
        assert_eq!(*calls.lock().unwrap(), ["prepare", "restore"]);
        assert!(!rx.try_iter().any(|event| matches!(event, Event::Ready(_))));
    }

    #[test]
    fn relay_bind_failure_restores_prepared_network() {
        let blocker = UdpSocket::bind("127.0.0.1:0").unwrap();
        let config = Config {
            listen: Ipv4Addr::LOCALHOST,
            port: blocker.local_addr().unwrap().port(),
            ..Config::default()
        };
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut fake = Fake {
            calls: calls.clone(),
            fail: false,
            expected_bind: None,
        };
        let (events, rx) = status_channel(Logger::disabled());
        let logs = Logger::disabled();
        assert!(run(&mut fake, config, &events, logs, &AtomicBool::new(false)).is_err());
        assert_eq!(*calls.lock().unwrap(), ["prepare", "restore"]);
        assert!(!rx.try_iter().any(|event| matches!(event, Event::Ready(_))));
    }

    #[test]
    fn cleanup_errors_are_reported_alongside_setup_errors() {
        struct Broken;
        impl NetworkBackend for Broken {
            fn prepare(
                &mut self,
                _: &Config,
                _: &Status,
                _: &AtomicBool,
            ) -> Result<String, String> {
                Err("setup failed".into())
            }
            fn healthy(&self) -> Result<(), String> {
                Ok(())
            }
            fn restore(&mut self) -> Result<(), String> {
                Err("cleanup failed".into())
            }
        }
        let (events, _events) = status_channel(Logger::disabled());
        let logs = Logger::disabled();
        let error = run(
            &mut Broken,
            Config::default(),
            &events,
            logs,
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(error.contains("setup failed"));
        assert!(error.contains("cleanup failed"));
    }

    #[test]
    fn file_logging_is_debug_only_and_excludes_hotspot_credentials() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("logging-contract-{}-{unique}.log", std::process::id());
        let path = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(&name);
        let config = Config {
            log_file: Some(name),
            ..Config::default()
        };
        let (events, _receiver) = status_channel(Logger::for_config(&config).unwrap());
        events
            .send(Event::Progress("Logging contract checked".into()))
            .unwrap();
        events
            .send(Event::Ready("Password: must-not-be-logged".into()))
            .unwrap();
        drop(events);
        if cfg!(debug_assertions) {
            let contents = std::fs::read_to_string(&path).unwrap();
            assert!(contents.contains("Logging contract checked"));
            assert!(!contents.contains("must-not-be-logged"));
            std::fs::remove_file(path).unwrap();
        } else {
            assert!(!path.exists(), "release logging must not create a file");
        }
    }
}
