//! Windows-only OS boundary. DNS parsing and relay code remain safe Rust.
use super::{
    connections,
    diagnostics::{StableAddress, address_state},
    wifi,
};
use crate::{
    config::Config,
    session::{Event, NetworkBackend, Status},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::{SocketAddrV4, UdpSocket},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use windows::{
    Networking::{
        Connectivity::{ConnectionProfile, NetworkInformation},
        NetworkOperators::{
            NetworkOperatorTetheringManager as Manager, TetheringOperationStatus,
            TetheringOperationalState,
        },
    },
    Win32::{
        Foundation::VARIANT_TRUE,
        NetworkManagement::WindowsFirewall::{
            INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_ALL,
            NET_FW_RULE_DIR_IN, NetFwPolicy2, NetFwRule,
        },
        System::{
            Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, CoTaskMemFree},
            WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
        },
        UI::Shell::{FOLDERID_ProgramData, IsUserAnAdmin, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
    },
    core::{BSTR, RuntimeType},
};
use windows_future::{AsyncStatus, IAsyncOperation};

const RULE: &str = "AvtoSoft DNS - managed hotspot UDP";
const GROUP: &str = "AvtoSoft.DNS.Managed.v1";

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    version: u8,
    profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_adapter: Option<String>,
    hotspot: bool,
    idle_timeout: Option<bool>,
    radios: Vec<wifi::Change>,
    firewall: bool,
}
impl Recovery {
    fn normalize(&mut self) -> Result<(), String> {
        if self.version == 1 {
            // In v1 false meant there was no recorded timeout change.
            if self.idle_timeout == Some(false) {
                self.idle_timeout = None;
            }
            self.version = 2;
        }
        if !matches!(self.version, 2 | 3)
            || (self.version == 2 && self.target_adapter.is_some())
            || (self.version == 3 && self.target_adapter.is_none())
        {
            return Err("Unsupported network recovery state version".into());
        }
        Ok(())
    }

    fn pending(&self) -> bool {
        self.hotspot || self.idle_timeout.is_some() || !self.radios.is_empty() || self.firewall
    }
}

pub(super) struct Network {
    manager: Option<Manager>,
    state: Recovery,
    path: PathBuf,
    journal_owned: bool,
    _machine_lock: fs::File,
}

fn error(context: &str, error: impl std::fmt::Display) -> String {
    format!("{context}: {error}")
}

pub(super) fn wait<T: RuntimeType>(operation: IAsyncOperation<T>) -> Result<T, String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while operation
        .Status()
        .map_err(|e| error("Windows operation status", e))?
        == AsyncStatus::Started
    {
        if Instant::now() >= deadline {
            let _ = operation.Cancel();
            return Err("Windows network operation timed out".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    operation
        .GetResults()
        .map_err(|e| error("Windows network operation", e))
}

fn set_idle_timeout(enabled: bool) -> Result<(), String> {
    let action = if enabled {
        Manager::EnableNoConnectionsTimeoutAsync()
    } else {
        Manager::DisableNoConnectionsTimeoutAsync()
    }
    .map_err(|e| error("Change hotspot idle timeout", e))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while action.Status().map_err(|e| e.to_string())? == AsyncStatus::Started {
        if Instant::now() >= deadline {
            let _ = action.Cancel();
            return Err("Hotspot idle-timeout change timed out".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    action
        .GetResults()
        .map_err(|e| error("Change hotspot idle timeout", e))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Manager::IsNoConnectionsTimeoutEnabled().map_err(|e| e.to_string())? != enabled {
        if Instant::now() >= deadline {
            return Err("Windows did not apply the requested hotspot idle timeout".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn optional_idle_timeout(result: windows::core::Result<bool>) -> Result<Option<bool>, String> {
    match result {
        Ok(enabled) => Ok(Some(enabled)),
        // This optional static interface was added in Windows 10 version 2004.
        Err(error) if error.code() == windows::Win32::Foundation::E_NOINTERFACE => Ok(None),
        Err(cause) => Err(error("Read hotspot idle timeout", cause)),
    }
}

fn check_cancel(stop: &AtomicBool) -> Result<(), String> {
    if stop.load(Ordering::Relaxed) {
        Err("Setup cancelled".into())
    } else {
        Ok(())
    }
}

pub(super) fn profile_key(profile: &ConnectionProfile) -> Result<String, String> {
    Ok(format!(
        "{:?}",
        profile
            .NetworkAdapter()
            .map_err(|e| e.to_string())?
            .NetworkAdapterId()
            .map_err(|e| e.to_string())?
    ))
}

fn profile_for(key: &str) -> Result<ConnectionProfile, String> {
    let profiles = NetworkInformation::GetConnectionProfiles().map_err(|e| e.to_string())?;
    for profile in profiles {
        if profile_key(&profile).is_ok_and(|id| id == key) {
            return Ok(profile);
        }
    }
    Err("Cannot restore the previous hotspot: its network adapter is unavailable. Reconnect it and tap DNS again.".into())
}

impl Network {
    pub(super) fn new() -> Result<Self, String> {
        // The production binary requests elevation at launch. A developer preview cannot mutate the network.
        if !unsafe { IsUserAnAdmin() }.as_bool() {
            return Err("Launch the AvtoSoft executable and accept its Windows administrator prompt to allow automatic hotspot setup.".into());
        }
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }
            .map_err(|e| error("Initialize Windows networking", e))?;
        let path = (|| {
            let folder =
                unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
                    .map_err(|e| e.to_string())?;
            let directory = unsafe { folder.to_string() };
            unsafe { CoTaskMemFree(Some(folder.0.cast())) };
            Ok::<_, String>(
                PathBuf::from(directory.map_err(|e| e.to_string())?)
                    .join("AvtoSoftDNS")
                    .join("session.json"),
            )
        })();
        let path = path.and_then(|path| {
            fs::create_dir_all(path.parent().ok_or("Invalid recovery directory")?)
                .map_err(|e| e.to_string())?;
            let lock = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path.with_extension("lock"))
                .map_err(|e| e.to_string())?;
            fs2::FileExt::try_lock_exclusive(&lock).map_err(|_| {
                "Another AvtoSoft network session is running on this computer".to_owned()
            })?;
            Ok((path, lock))
        });
        match path {
            Ok((path, lock)) => Ok(Self {
                manager: None,
                state: Recovery {
                    version: 2,
                    ..Recovery::default()
                },
                path,
                journal_owned: false,
                _machine_lock: lock,
            }),
            Err(e) => {
                unsafe { RoUninitialize() };
                Err(e)
            }
        }
    }

    fn save(&mut self) -> Result<(), String> {
        fs::create_dir_all(self.path.parent().ok_or("Invalid recovery path")?)
            .map_err(|e| e.to_string())?;
        let temporary = self.path.with_extension("tmp");
        let mut file =
            fs::File::create(&temporary).map_err(|e| error("Save network recovery state", e))?;
        file.write_all(&serde_json::to_vec(&self.state).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(temporary, &self.path).map_err(|e| error("Commit network recovery state", e))?;
        self.journal_owned = true;
        Ok(())
    }

    fn recover(&mut self, events: &Status) -> Result<(), String> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                self.state = serde_json::from_slice(&bytes)
                    .map_err(|e| error("Read network recovery state", e))?;
                self.state.normalize()?;
                self.journal_owned = true;
                let _ = events.send(Event::Progress(
                    "Recovering previous network session...".into(),
                ));
                if self.state.hotspot {
                    let profile = profile_for(&self.state.profile)?;
                    let target = if let Some(key) = &self.state.target_adapter {
                        Some(connections::wifi_targets(events)?.into_iter().find(|adapter| {
                            adapter.NetworkAdapterId().is_ok_and(|id| format!("{id:?}") == *key)
                        }).ok_or("Cannot restore the previous hotspot: its network adapter is unavailable. Reconnect it and tap DNS again.")?)
                    } else {
                        None
                    };
                    self.manager = Some(
                        match target {
                            Some(adapter) => Manager::CreateFromConnectionProfileWithTargetAdapter(
                                &profile, &adapter,
                            ),
                            None => Manager::CreateFromConnectionProfile(&profile),
                        }
                        .map_err(|e| e.to_string())?,
                    );
                }
                self.restore()?;
                self.manager = None;
                self.state = Recovery {
                    version: 2,
                    ..Recovery::default()
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(error("Read network recovery state", e)),
        }
        Ok(())
    }

    fn enable_wifi(&mut self, events: &Status, stop: &AtomicBool) -> Result<(), String> {
        for change in wifi::plan()? {
            check_cancel(stop)?;
            let _ = events.send(Event::Progress("Enabling Wi-Fi...".into()));
            self.state.radios.push(change.clone());
            self.save()?;
            wifi::set(&change, true)?;
        }
        Ok(())
    }

    fn add_firewall(&mut self, config: &Config) -> Result<(), String> {
        // COM interfaces are created, used and released on the session worker.
        unsafe {
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| e.to_string())?;
            let rules = policy.Rules().map_err(|e| e.to_string())?;
            match rules.Item(&BSTR::from(RULE)) {
                Ok(existing) => {
                    if existing.Grouping().map_err(|e| e.to_string())? != GROUP {
                        return Err("A firewall rule with AvtoSoft's name already exists and belongs to another application".into());
                    }
                    rules.Remove(&BSTR::from(RULE)).map_err(|e| e.to_string())?;
                }
                Err(e) if e.code() == windows::core::HRESULT::from_win32(2) => (),
                Err(e) => return Err(error("Read DNS firewall rule", e)),
            }
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| e.to_string())?;
            rule.SetName(&BSTR::from(RULE)).map_err(|e| e.to_string())?;
            rule.SetGrouping(&BSTR::from(GROUP))
                .map_err(|e| e.to_string())?;
            rule.SetApplicationName(&BSTR::from(
                std::env::current_exe()
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .as_ref(),
            ))
            .map_err(|e| e.to_string())?;
            rule.SetProtocol(17).map_err(|e| e.to_string())?;
            rule.SetLocalPorts(&BSTR::from(config.port.to_string()))
                .map_err(|e| e.to_string())?;
            rule.SetLocalAddresses(&BSTR::from(config.listen.to_string()))
                .map_err(|e| e.to_string())?;
            rule.SetRemoteAddresses(&BSTR::from("192.168.137.0/255.255.255.0"))
                .map_err(|e| e.to_string())?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)
                .map_err(|e| e.to_string())?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| e.to_string())?;
            rule.SetAction(NET_FW_ACTION_ALLOW)
                .map_err(|e| e.to_string())?;
            rule.SetEnabled(VARIANT_TRUE).map_err(|e| e.to_string())?;
            self.state.firewall = true;
            self.save()?;
            rules
                .Add(&rule)
                .map_err(|e| error("Allow hotspot DNS through Windows Firewall", e))?;
        }
        Ok(())
    }
}

impl NetworkBackend for Network {
    fn prepare(
        &mut self,
        config: &Config,
        events: &Status,
        stop: &AtomicBool,
    ) -> Result<String, String> {
        self.recover(events)?;
        self.enable_wifi(events, stop)?;
        check_cancel(stop)?;
        let _ = events.send(Event::Progress("Finding the Internet connection...".into()));
        let selected = connections::select_connection(events, stop)?;
        self.state.profile = profile_key(&selected.profile)?;
        self.state.target_adapter = selected
            .target
            .as_ref()
            .map(|adapter| {
                adapter
                    .NetworkAdapterId()
                    .map(|id| format!("{id:?}"))
                    .map_err(|e| e.to_string())
            })
            .transpose()?;
        self.state.version = if self.state.target_adapter.is_some() {
            3
        } else {
            2
        };
        self.manager = Some(selected.manager);
        let manager = self.manager.as_ref().unwrap().clone();
        let deadline = Instant::now() + Duration::from_secs(15);
        let original_state = loop {
            check_cancel(stop)?;
            let state = manager
                .TetheringOperationalState()
                .map_err(|e| e.to_string())?;
            if state != TetheringOperationalState::InTransition {
                break state;
            }
            if Instant::now() >= deadline {
                return Err("Windows Mobile Hotspot is busy with another operation".into());
            }
            thread::sleep(Duration::from_millis(100));
        };
        if original_state == TetheringOperationalState::Unknown {
            return Err("Windows cannot determine the Mobile Hotspot state".into());
        }
        // Snapshot before starting the hotspot: Windows can change this setting
        // as part of startup, so reading it afterward loses the original value.
        events.diagnostic("Checking optional hotspot idle-timeout control...");
        self.state.idle_timeout = optional_idle_timeout(Manager::IsNoConnectionsTimeoutEnabled())?;
        if self.state.idle_timeout.is_none() {
            events.diagnostic("Hotspot idle-timeout API unavailable (E_NOINTERFACE); using Windows default timeout without modifying it");
        }
        self.save()?;
        if original_state == TetheringOperationalState::Off {
            check_cancel(stop)?;
            let _ = events.send(Event::Progress("Starting Mobile Hotspot...".into()));
            self.state.hotspot = true;
            self.save()?;
            let outcome = wait(manager.StartTetheringAsync().map_err(|e| e.to_string())?)?;
            let status = outcome.Status().map_err(|e| e.to_string())?;
            if status != TetheringOperationStatus::Success {
                return Err(format!(
                    "Windows could not start Mobile Hotspot ({status:?}): {}",
                    outcome.AdditionalErrorMessage().unwrap_or_default()
                ));
            }
        }
        check_cancel(stop)?;
        // Windows 10 2004+ can keep the hotspot alive even when no clients are connected.
        if self.state.idle_timeout.is_some() {
            set_idle_timeout(false)?;
        }
        let _ = events.send(Event::Progress("Waiting for the hotspot adapter...".into()));
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut stable = StableAddress::default();
        let mut last_state = String::new();
        loop {
            check_cancel(stop)?;
            let addresses = address_state(config.listen)?;
            let binding = UdpSocket::bind(SocketAddrV4::new(config.listen, 0)).map(|_| ());
            let interface = addresses
                .iter()
                .find(|state| state.preferred)
                .filter(|_| binding.is_ok())
                .map(|state| state.interface);
            let state = format!(
                "Hotspot IP {}: {addresses:?}; bind={:?}",
                config.listen,
                binding.as_ref().map(|_| ()).map_err(|e| e.raw_os_error())
            );
            if state != last_state {
                events.diagnostic(&state);
                last_state = state;
            }
            if stable.observe(interface, Instant::now()) {
                events.diagnostic(
                    "Hotspot address has remained preferred and bindable for 2 seconds",
                );
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "Windows did not create the hotspot adapter at {}. Setup was rolled back.",
                    config.listen
                ));
            }
            thread::sleep(Duration::from_millis(200));
        }
        let _ = events.send(Event::Progress(
            "Allowing hotspot DNS through the firewall...".into(),
        ));
        self.add_firewall(config)?;
        let access_point = manager
            .GetCurrentAccessPointConfiguration()
            .map_err(|e| e.to_string())?;
        let ssid = access_point.Ssid().map_err(|e| e.to_string())?;
        let password = access_point.Passphrase().map_err(|e| e.to_string())?;
        // Only sent to the UI; never log or persist the hotspot password.
        Ok(format!("Wi-Fi: {ssid}\nPassword: {password}"))
    }

    fn healthy(&self) -> Result<(), String> {
        if self
            .manager
            .as_ref()
            .ok_or("Hotspot session is unavailable")?
            .TetheringOperationalState()
            .map_err(|e| e.to_string())?
            != TetheringOperationalState::On
        {
            return Err("Windows stopped Mobile Hotspot. DNS has been stopped and the network is being restored.".into());
        }
        Ok(())
    }

    fn restore(&mut self) -> Result<(), String> {
        if !self.journal_owned {
            return Ok(());
        }
        let mut errors = Vec::new();
        if self.state.firewall {
            let result = (|| -> windows::core::Result<()> {
                unsafe {
                    let policy: INetFwPolicy2 =
                        CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
                    let rules = policy.Rules()?;
                    match rules.Item(&BSTR::from(RULE)) {
                        Ok(rule) if rule.Grouping()? == GROUP => rules.Remove(&BSTR::from(RULE))?,
                        Ok(_) => (),
                        Err(e) if e.code() == windows::core::HRESULT::from_win32(2) => (),
                        Err(e) => return Err(e),
                    }
                    Ok(())
                }
            })();
            match result {
                Ok(()) => self.state.firewall = false,
                Err(e) => errors.push(error("Remove DNS firewall rule", e)),
            }
        }
        if self.state.hotspot {
            let result = (|| {
                let manager = self.manager.as_ref().ok_or("Hotspot manager unavailable")?;
                if manager
                    .TetheringOperationalState()
                    .map_err(|e| e.to_string())?
                    != TetheringOperationalState::Off
                {
                    let outcome = wait(manager.StopTetheringAsync().map_err(|e| e.to_string())?)?;
                    if outcome.Status().map_err(|e| e.to_string())?
                        != TetheringOperationStatus::Success
                    {
                        return Err("Windows could not stop Mobile Hotspot".into());
                    }
                }
                Ok::<_, String>(())
            })();
            match result {
                Ok(()) => self.state.hotspot = false,
                Err(e) => errors.push(e),
            }
        }
        if let Some(original) = self.state.idle_timeout {
            match set_idle_timeout(original) {
                Ok(()) => self.state.idle_timeout = None,
                Err(e) => errors.push(error("Restore hotspot timeout", e)),
            }
        }
        if !self.state.hotspot {
            let mut pending = Vec::new();
            for change in &self.state.radios {
                if let Err(error) = wifi::set(change, false) {
                    errors.push(error);
                    pending.push(change.clone());
                }
            }
            self.state.radios = pending;
        }
        if self.state.pending() {
            if let Err(e) = self.save() {
                errors.push(e);
            }
        } else if let Err(e) = fs::remove_file(&self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            errors.push(e.to_string());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        self.manager.take();
        unsafe { RoUninitialize() };
    }
}

#[cfg(test)]
mod tests {
    use super::{Recovery, optional_idle_timeout};

    #[test]
    fn missing_optional_timeout_api_does_not_block_hotspot_but_other_errors_remain_fatal() {
        use windows::{
            Win32::Foundation::{E_ACCESSDENIED, E_NOINTERFACE},
            core::Error,
        };
        assert_eq!(optional_idle_timeout(Ok(false)).unwrap(), Some(false));
        assert_eq!(optional_idle_timeout(Ok(true)).unwrap(), Some(true));
        assert_eq!(
            optional_idle_timeout(Err(Error::from_hresult(E_NOINTERFACE))).unwrap(),
            None
        );
        assert!(optional_idle_timeout(Err(Error::from_hresult(E_ACCESSDENIED))).is_err());
    }

    #[test]
    fn legacy_recovery_keeps_explicit_false_timeout_and_omits_new_target_field() {
        for version in [1, 2] {
            let json = format!(
                r#"{{"version":{version},"profile":"upstream","hotspot":true,"idle_timeout":false,"radios":[],"firewall":true}}"#
            );
            let mut state: Recovery = serde_json::from_str(&json).unwrap();
            state.normalize().unwrap();
            assert_eq!(state.version, 2);
            assert_eq!(
                state.idle_timeout,
                if version == 1 { None } else { Some(false) }
            );
            assert!(state.target_adapter.is_none());
            assert!(
                !serde_json::to_string(&state)
                    .unwrap()
                    .contains("target_adapter")
            );
        }
    }

    #[test]
    fn explicit_target_survives_recovery_serialization_and_is_required_by_version_three() {
        let original = Recovery {
            version: 3,
            profile: "upstream-guid".into(),
            target_adapter: Some("wifi-guid".into()),
            hotspot: true,
            idle_timeout: Some(true),
            ..Default::default()
        };
        let mut restored: Recovery =
            serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
        restored.normalize().unwrap();
        assert_eq!(restored.profile, "upstream-guid");
        assert_eq!(restored.target_adapter.as_deref(), Some("wifi-guid"));
        assert!(restored.hotspot);
        restored.target_adapter = None;
        assert!(restored.normalize().is_err());
    }
}
