#[cfg(windows)]
mod adapters;
#[cfg(windows)]
mod connections;
#[cfg(windows)]
mod diagnostics;
#[cfg(windows)]
mod ipv4_backup;
#[cfg(windows)]
mod selection;
#[cfg(windows)]
mod sharing;
#[cfg(windows)]
mod wifi;
#[cfg(windows)]
mod windows;

pub(crate) fn log_network_state(
    logger: &crate::logging::Logger,
    config: &crate::config::Config,
    stage: &str,
) {
    #[cfg(all(windows, debug_assertions))]
    diagnostics::log_network_state(logger, config, stage);
    #[cfg(not(all(windows, debug_assertions)))]
    let _ = (logger, config, stage);
}

#[cfg(windows)]
pub(crate) fn create() -> Result<Box<dyn crate::session::NetworkBackend>, String> {
    Ok(Box::new(windows::Network::new()?))
}

#[cfg(not(windows))]
pub(crate) fn create() -> Result<Box<dyn crate::session::NetworkBackend>, String> {
    Err("Automatic Mobile Hotspot setup requires Windows 10/11".into())
}
