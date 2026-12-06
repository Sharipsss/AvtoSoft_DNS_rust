#[cfg(windows)]
mod wifi;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) fn create() -> Result<Box<dyn crate::session::NetworkBackend>, String> {
    Ok(Box::new(windows::Network::new()?))
}

#[cfg(not(windows))]
pub(crate) fn create() -> Result<Box<dyn crate::session::NetworkBackend>, String> {
    Err("Automatic Mobile Hotspot setup requires Windows 10/11".into())
}
