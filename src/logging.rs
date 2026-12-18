//! Debug diagnostics go to a file and console. Release builds contain no log sink.
#[cfg(debug_assertions)]
use std::{
    fs::{File, OpenOptions},
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[cfg(debug_assertions)]
enum Entry {
    Line(String),
    Flush(mpsc::Sender<()>),
}

#[cfg(debug_assertions)]
struct Sink {
    sender: Option<SyncSender<Entry>>,
    worker: Option<JoinHandle<()>>,
    dropped: Arc<AtomicUsize>,
}

#[cfg(debug_assertions)]
impl Sink {
    fn new(mut file: File) -> Result<Self, String> {
        let (console, output) = mpsc::sync_channel::<String>(256);
        thread::Builder::new()
            .name("log-console".into())
            .spawn(move || {
                for line in output {
                    let _ = writeln!(std::io::stderr().lock(), "{line}");
                }
            })
            .map_err(|e| e.to_string())?;
        let (sender, input) = mpsc::sync_channel(2048);
        let dropped = Arc::new(AtomicUsize::new(0));
        let lost = dropped.clone();
        let worker = thread::Builder::new()
            .name("log-file".into())
            .spawn(move || {
                for entry in input {
                    let count = lost.swap(0, Ordering::Relaxed);
                    if count > 0 {
                        let _ = writeln!(file, "[logging] {count} entries dropped: log queue full");
                    }
                    match entry {
                        Entry::Line(line) => {
                            let _ = writeln!(file, "{line}");
                            let _ = file.flush();
                            // A paused Windows console must never hold up file logging or DNS.
                            let _ = console.try_send(line);
                        }
                        Entry::Flush(done) => {
                            let _ = file.flush();
                            let _ = done.send(());
                        }
                    }
                }
                let _ = file.flush();
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            sender: Some(sender),
            worker: Some(worker),
            dropped,
        })
    }
}

#[cfg(debug_assertions)]
impl Drop for Sink {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Clone, Default)]
pub struct Logger {
    #[cfg(debug_assertions)]
    file: Option<Arc<Sink>>,
}

impl Logger {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn for_config(config: &crate::config::Config) -> Result<Self, String> {
        #[cfg(debug_assertions)]
        if let Some(path) = &config.log_file {
            let executable = std::env::current_exe().map_err(|e| e.to_string())?;
            let directory = executable
                .parent()
                .ok_or("Cannot find application directory")?;
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(directory.join(path))
                .map_err(|e| format!("Cannot open debug log: {e}"))?;
            let logger = Self {
                file: Some(Arc::new(Sink::new(file)?)),
            };
            logger.write(&format!(
                "=== AvtoSoft DNS {} DEBUG; OS={}; arch={}; PID={} ===",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                std::process::id(),
            ));
            logger.write(
                "Diagnostic revision: R5 - automatic ICS repair; nonblocking logs; DNS timings",
            );
            logger.write(&format!(
                "Config: listen={}:{}; upstream={}:{}; timeout={}s; static_records={}",
                config.listen,
                config.port,
                config.upstream,
                config.upstream_port,
                config.timeout_seconds,
                config.records.len(),
            ));
            logger.write(&format!("Log file: {}", directory.join(path).display()));
            return Ok(logger);
        }
        #[cfg(not(debug_assertions))]
        let _ = config;
        Ok(Self::disabled())
    }

    pub fn write(&self, line: &str) {
        #[cfg(debug_assertions)]
        if let Some(file) = &self.file {
            let entry = format!(
                "[{}] [{}] {line}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f %:z"),
                std::thread::current().name().unwrap_or("unnamed"),
            );
            if file
                .sender
                .as_ref()
                .unwrap()
                .try_send(Entry::Line(entry))
                .is_err()
            {
                file.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        #[cfg(not(debug_assertions))]
        let _ = line;
    }

    pub fn flush(&self) {
        #[cfg(debug_assertions)]
        if let Some(file) = &self.file {
            let (done, wait) = mpsc::channel();
            if file
                .sender
                .as_ref()
                .unwrap()
                .try_send(Entry::Flush(done))
                .is_ok()
            {
                let _ = wait.recv_timeout(Duration::from_secs(2));
            }
        }
    }
}

#[cfg(debug_assertions)]
pub(crate) fn install_panic_hook(logger: Logger) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        logger.write(&format!("PANIC: {info}"));
        logger.write(&format!(
            "Backtrace:\n{}",
            std::backtrace::Backtrace::force_capture()
        ));
        logger.flush();
        previous(info);
    }));
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;

    #[test]
    fn full_log_queue_never_blocks_dns_caller() {
        let (sender, _blocked_output) = mpsc::sync_channel(1);
        let logger = Logger {
            file: Some(Arc::new(Sink {
                sender: Some(sender),
                worker: None,
                dropped: Arc::new(AtomicUsize::new(0)),
            })),
        };
        let (done, wait) = mpsc::channel();
        let worker = thread::spawn(move || {
            for _ in 0..100 {
                logger.write("query");
            }
            assert_eq!(
                logger
                    .file
                    .as_ref()
                    .unwrap()
                    .dropped
                    .load(Ordering::Relaxed),
                99
            );
            done.send(()).unwrap();
        });
        wait.recv_timeout(Duration::from_secs(2))
            .expect("DNS caller blocked on full log queue");
        worker.join().unwrap();
    }
}
