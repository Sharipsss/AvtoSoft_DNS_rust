//! File-only diagnostics. Release builds contain no file sink or in-memory log queue.
#[cfg(debug_assertions)]
use std::{
    fs::{File, OpenOptions},
    io::Write,
    sync::{Arc, Mutex},
};

#[derive(Clone, Default)]
pub struct Logger {
    #[cfg(debug_assertions)]
    file: Option<Arc<Mutex<File>>>,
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
            return Ok(Self {
                file: Some(Arc::new(Mutex::new(file))),
            });
        }
        #[cfg(not(debug_assertions))]
        let _ = config;
        Ok(Self::disabled())
    }

    pub fn write(&self, line: &str) {
        #[cfg(debug_assertions)]
        if let Some(file) = &self.file
            && let Ok(mut file) = file.lock()
        {
            let _ = writeln!(
                file,
                "[{}] {line}",
                chrono::Local::now().format("%H:%M:%S%.3f")
            );
        }
        #[cfg(not(debug_assertions))]
        let _ = line;
    }
}
