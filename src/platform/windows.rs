//! Windows-only OS boundary. DNS parsing and relay code remain safe Rust.
use super::{
    adapters, connections,
    diagnostics::{StableAddress, address_state},
    sharing, wifi,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sharing: Option<sharing::Journal>,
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
        if !matches!(self.version, 2..=4)
            || (self.version == 2 && self.target_adapter.is_some())
            || (self.version == 3 && self.target_adapter.is_none())
            || (self.version == 4) != self.sharing.is_some()
        {
            return Err("Unsupported network recovery state version".into());
        }
        if let Some(sharing) = &self.sharing {
            sharing.validate()?;
        }
        Ok(())
    }

    fn pending(&self) -> bool {
        self.hotspot
            || self.idle_timeout.is_some()
            || !self.radios.is_empty()
            || self.firewall
            || self.sharing.is_some()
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
    fn configure_sharing(
        &mut self,
        baseline: &Result<sharing::Baseline, String>,
        private: &str,
        force: bool,
        events: &Status,
    ) -> Result<(), String> {
        if self.state.sharing.is_some() {
            return Ok(());
        }
        let manager = sharing::Sharing::open().map_err(|e| error("Inspect Internet sharing", e))?;
        let current = manager
            .bindings()
            .map_err(|e| error("Inspect Internet sharing", e))?;
        if !force && current.iter().all(|binding| binding.role.is_none()) {
            // Modern Windows can manage hotspot NAT without legacy ICS bindings.
            // Give WinRT time to configure the address before attempting a repair.
            return Ok(());
        }
        if sharing::plan(&current, &current, &self.state.profile, private, force)?.is_empty() {
            return Ok(());
        }
        let baseline = baseline
            .as_ref()
            .map_err(|e| error("Back up Internet sharing", e))?;
        let journal = manager.journal(baseline, &self.state.profile, private, force)?;
        if let Some(journal) = journal {
            let _ = events.send(Event::Progress("Configuring Internet sharing...".into()));
            events.diagnostic(&format!(
                "Repairing sharing: upstream={} private={private}",
                self.state.profile
            ));
            self.state.sharing = Some(journal);
            self.state.version = 4;
            // No EnableSharing/DisableSharing call can happen before durable backup.
            self.save()?;
            self.state.sharing.as_ref().unwrap().apply(|id, role| {
                events.diagnostic(&format!("ICS {id} -> {role:?}"));
                manager.set_role(id, role)
            })?;
            let verified = manager.bindings()?;
            if !sharing::plan(&verified, &verified, &self.state.profile, private, false)?.is_empty()
            {
                return Err("Windows did not apply the requested Internet sharing bindings".into());
            }
        }
        Ok(())
    }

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
        let before_adapters = adapters::list()?;
        let previous_up: Vec<_> = before_adapters
            .iter()
            .filter(|adapter| adapter.up)
            .map(|adapter| adapter.id.clone())
            .collect();
        let baseline =
            sharing::Sharing::open().and_then(|sharing| sharing.baseline(&before_adapters));
        if let Err(error) = &baseline {
            events.diagnostic(&format!("ICS backup unavailable: {error}"));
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
        let adapter_deadline = Instant::now() + Duration::from_secs(15);
        let private = loop {
            check_cancel(stop)?;
            let current = adapters::list()?;
            let private_ids = sharing::Sharing::open()
                .and_then(|sharing| sharing.bindings())
                .map(|bindings| {
                    bindings
                        .into_iter()
                        .filter(|binding| binding.role == Some(sharing::Role::Private))
                        .map(|binding| binding.id)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let selection =
                adapters::hotspot(&current, &previous_up, &private_ids, self.state.hotspot);
            if let Ok(Some(adapter)) = &selection {
                break adapter.clone();
            }
            // WinRT can briefly activate several ports before ICS reports its private port.
            // A newly active virtual WLAN port with the configured IP is also unambiguous.
            let addressed: Vec<_> = current
                .iter()
                .filter(|adapter| {
                    adapter.up
                        && adapter.virtual_wifi
                        && (!self.state.hotspot || !previous_up.contains(&adapter.id))
                        && address_state(config.listen).is_ok_and(|states| {
                            states.iter().any(|state| state.interface == adapter.index)
                        })
                })
                .collect();
            if addressed.len() == 1 {
                break addressed[0].clone();
            }
            if Instant::now() >= adapter_deadline {
                events.diagnostic(&format!("Virtual adapter candidates: {:?}; previous_up={previous_up:?}; shared_private={private_ids:?}", current.iter().filter(|a| a.virtual_wifi).collect::<Vec<_>>()));
                selection?;
                return Err(
                    "Windows did not expose the active Wi-Fi Direct hotspot adapter".into(),
                );
            }
            thread::sleep(Duration::from_millis(200));
        };
        events.diagnostic(&format!(
            "Hotspot interface: GUID={} index={} name={:?}",
            private.id, private.index, private.alias
        ));
        // A correct existing address can work on systems where legacy COM inspection
        // is unavailable. Incorrect/missing bindings require a successful backup.
        if let Err(error) = self.configure_sharing(&baseline, &private.id, false, events) {
            let has_address = address_state(config.listen)?
                .iter()
                .any(|state| state.interface == private.index);
            if self.state.sharing.is_some() || !has_address {
                return Err(error);
            }
            events.diagnostic(&format!(
                "ICS inspection skipped for an already-addressed hotspot: {error}"
            ));
        }
        let _ = events.send(Event::Progress("Waiting for the hotspot adapter...".into()));
        let deadline = Instant::now() + Duration::from_secs(20);
        let repair_after = Instant::now() + Duration::from_secs(5);
        let mut retried_binding = false;
        let mut stable = StableAddress::default();
        let mut last_state = String::new();
        loop {
            check_cancel(stop)?;
            let addresses = address_state(config.listen)?;
            let binding = UdpSocket::bind(SocketAddrV4::new(config.listen, 0)).map(|_| ());
            let interface = addresses
                .iter()
                .find(|state| state.preferred && state.interface == private.index)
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
            if !retried_binding
                && self.state.sharing.is_none()
                && Instant::now() >= repair_after
                && !addresses
                    .iter()
                    .any(|state| state.interface == private.index)
            {
                self.configure_sharing(&baseline, &private.id, true, events)?;
                retried_binding = true;
                stable = StableAddress::default();
                let _ = events.send(Event::Progress("Waiting for the hotspot adapter...".into()));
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
        if let Some(journal) = &self.state.sharing {
            match sharing::Sharing::open().and_then(|sharing| sharing.restore(journal)) {
                Ok(()) => {
                    let journal = self.state.sharing.take();
                    self.state.version = if self.state.target_adapter.is_some() {
                        3
                    } else {
                        2
                    };
                    // Clear durable ownership before changing hotspot/radio state.
                    if let Err(error) = self.save() {
                        self.state.sharing = journal;
                        self.state.version = 4;
                        errors.push(error);
                    }
                }
                Err(error) => errors.push(format!("Restore Internet sharing: {error}")),
            }
        }
        // Keep the virtual port present while a failed ICS/IPv4 rollback is pending.
        if self.state.hotspot && self.state.sharing.is_none() {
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
    #[ignore = "requires administrator and Wi-Fi hardware; starts, rebinds and restores the real hotspot"]
    fn native_sharing_roundtrip() {
        use super::*;
        let result = (|| -> Result<(), String> {
            let mut network = Network::new()?;
            let mut config = Config::embedded()?;
            config.log_file = Some("native-sharing-roundtrip.log".into());
            let logger = crate::logging::Logger::for_config(&config)?;
            let (events, _receiver) = crate::session::status_channel(logger.clone());
            network
                .recover(&events)
                .map_err(|e| format!("Live recovery: {e}"))?;
            let sharing = sharing::Sharing::open().map_err(|e| format!("Live ICS open: {e}"))?;
            let baseline = sharing
                .baseline(&adapters::list()?)
                .map_err(|e| format!("Live ICS baseline: {e}"))?;
            let original = serde_json::to_value(&baseline.bindings).map_err(|e| e.to_string())?;
            // Cleanup runs even if a native call or assertion fails partway through.
            let exercise = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> Result<(), String> {
                    let stop = AtomicBool::new(false);
                    network.prepare(&config, &events, &stop)?;
                    let address = address_state(config.listen)?
                        .into_iter()
                        .find(|a| a.preferred)
                        .ok_or("Hotspot address missing after preparation")?;
                    let private = adapters::list()?
                        .into_iter()
                        .find(|a| a.index == address.interface)
                        .ok_or("Hotspot interface missing")?;
                    if sharing
                        .bindings()?
                        .iter()
                        .any(|binding| binding.id == private.id)
                    {
                        network.configure_sharing(&Ok(baseline), &private.id, true, &events)?;
                    } else {
                        events.diagnostic("This Windows version does not expose the hotspot port to legacy ICS; checking normal WinRT lifecycle only");
                    }
                    let deadline = Instant::now() + Duration::from_secs(20);
                    loop {
                        if address_state(config.listen)?
                            .iter()
                            .any(|a| a.preferred && a.interface == private.index)
                            && UdpSocket::bind(SocketAddrV4::new(config.listen, 0)).is_ok()
                        {
                            break;
                        }
                        if Instant::now() >= deadline {
                            return Err("Hotspot address did not recover after ICS rebind".into());
                        }
                        thread::sleep(Duration::from_millis(200));
                    }
                    let relay = crate::relay::Relay::start(config.clone(), logger.clone())?;
                    let socket = UdpSocket::bind(SocketAddrV4::new(config.listen, 0))
                        .map_err(|e| e.to_string())?;
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .map_err(|e| e.to_string())?;
                    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03api\x08xchanger\x02cn\x00\x00\x01\x00\x01";
                    socket
                        .send_to(query, relay.address)
                        .map_err(|e| e.to_string())?;
                    let mut response = [0u8; 512];
                    let n = socket.recv(&mut response).map_err(|e| e.to_string())?;
                    if n < 4 || response[n - 4..n] != [78, 140, 252, 109] {
                        return Err("Wrong DNS answer after ICS repair".into());
                    }
                    drop(relay);
                    Ok(())
                },
            ));
            let cleanup = network.restore();
            logger.flush();
            cleanup?;
            exercise.map_err(|_| "Native sharing check panicked".to_owned())??;
            let after = serde_json::to_value(sharing.bindings()?).map_err(|e| e.to_string())?;
            if original != after {
                return Err("Sharing bindings did not return to the original baseline".into());
            }
            Ok(())
        })();
        let output = std::env::current_exe()
            .unwrap()
            .with_extension("sharing-result.json");
        fs::write(output, serde_json::to_vec_pretty(&result).unwrap()).unwrap();
        result.unwrap();
    }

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

    #[test]
    fn sharing_recovery_requires_valid_durable_journal_and_preserves_original_binding() {
        let json = r#"{"version":4,"profile":"upstream","hotspot":true,"idle_timeout":null,"radios":[],"firewall":false,"sharing":{"connections":[{"before":{"id":"11111111-1111-1111-1111-111111111111","role":"Private"},"after":null,"ipv4":null,"mappings":[]}]}}"#;
        let mut state: Recovery = serde_json::from_str(json).unwrap();
        state.normalize().unwrap();
        assert!(state.pending());
        let mut restored: Recovery =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        restored.normalize().unwrap();
        assert_eq!(
            restored.sharing.as_ref().unwrap().connections[0]
                .before
                .role,
            Some(super::sharing::Role::Private)
        );
        restored.sharing = None;
        assert!(restored.normalize().is_err());
        let mut invalid: Recovery =
            serde_json::from_str(&json.replace("11111111-1111-1111-1111-111111111111", "invalid"))
                .unwrap();
        assert!(invalid.normalize().is_err());
    }
}
