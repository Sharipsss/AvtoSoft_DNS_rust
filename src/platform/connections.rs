//! Read-only profile discovery and construction of a tethering manager.
use super::{
    selection::{self, Candidate, Selected},
    wifi,
    windows::{profile_key, wait},
};
use crate::session::Status;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use windows::{
    Devices::WiFi::WiFiAdapter,
    Networking::{
        Connectivity::{
            ConnectionProfile, NetworkAdapter, NetworkConnectivityLevel, NetworkInformation,
        },
        NetworkOperators::{
            NetworkOperatorTetheringManager as Manager, TetheringCapability,
            TetheringOperationalState,
        },
    },
};

fn capability_name(value: TetheringCapability) -> &'static str {
    match value.0 {
        0 => "Enabled",
        1 => "DisabledByGroupPolicy",
        2 => "DisabledByHardwareLimitation",
        3 => "DisabledByOperator",
        4 => "DisabledBySku",
        5 => "DisabledByRequiredAppNotInstalled",
        6 => "DisabledDueToUnknownCause",
        7 => "DisabledBySystemCapability",
        _ => "Unknown capability",
    }
}

fn profiles(events: &Status) -> Vec<Candidate<ConnectionProfile>> {
    let mut profiles = Vec::new();
    if let Ok(profile) = NetworkInformation::GetInternetConnectionProfile() {
        profiles.push(profile);
    }
    match NetworkInformation::GetConnectionProfiles() {
        Ok(available) => {
            for profile in available {
                if profile.GetNetworkConnectivityLevel().is_ok_and(|level| {
                    matches!(
                        level,
                        NetworkConnectivityLevel::InternetAccess
                            | NetworkConnectivityLevel::ConstrainedInternetAccess
                    )
                }) {
                    profiles.push(profile);
                }
            }
        }
        Err(error) => events.diagnostic(&format!("Cannot enumerate Internet profiles: {error}")),
    }
    let mut keys = Vec::new();
    let mut candidates = Vec::new();
    for profile in profiles {
        let Ok(key) = profile_key(&profile) else {
            continue;
        };
        if keys.contains(&key) {
            continue;
        }
        keys.push(key.clone());
        let description = format!(
            "profile={:?}; adapter={key}; interface_type={:?}; connectivity={:?}",
            profile.ProfileName(),
            profile
                .NetworkAdapter()
                .and_then(|adapter| adapter.IanaInterfaceType()),
            profile.GetNetworkConnectivityLevel()
        );
        let capability = match Manager::GetTetheringCapabilityFromConnectionProfile(&profile) {
            Ok(value) => {
                events.diagnostic(&format!(
                    "Hotspot candidate: {description}; capability={} ({})",
                    capability_name(value),
                    value.0
                ));
                Some(value.0)
            }
            Err(error) => {
                events.diagnostic(&format!(
                    "Hotspot candidate: {description}; capability query failed: {error}"
                ));
                None
            }
        };
        candidates.push(Candidate {
            profile,
            description,
            capability,
        });
    }
    candidates
}

pub(super) fn wifi_targets(events: &Status) -> Result<Vec<NetworkAdapter>, String> {
    let physical = wifi::interface_ids()?;
    let mut targets = Vec::new();
    let mut add = |adapter: NetworkAdapter| {
        if adapter.IanaInterfaceType().ok() == Some(71)
            && adapter
                .NetworkAdapterId()
                .is_ok_and(|id| physical.contains(&id))
            && !targets.iter().any(|existing: &NetworkAdapter| {
                existing.NetworkAdapterId().ok() == adapter.NetworkAdapterId().ok()
            })
        {
            targets.push(adapter);
        }
    };
    if let Ok(profiles) = NetworkInformation::GetConnectionProfiles() {
        for profile in profiles {
            if let Ok(adapter) = profile.NetworkAdapter() {
                add(adapter);
            }
        }
    }
    if let Ok(hosts) = NetworkInformation::GetHostNames() {
        for host in hosts {
            if let Ok(adapter) = host.IPInformation().and_then(|info| info.NetworkAdapter()) {
                add(adapter);
            }
        }
    }
    // Enumerate disconnected hardware too. This requests no network scan or access prompt.
    match WiFiAdapter::FindAllAdaptersAsync()
        .map_err(|e| e.to_string())
        .and_then(wait)
    {
        Ok(adapters) => {
            for wifi in adapters {
                if let Ok(adapter) = wifi.NetworkAdapter() {
                    add(adapter);
                }
            }
        }
        Err(error) => events.diagnostic(&format!(
            "Additional Wi-Fi adapter discovery unavailable: {error}"
        )),
    }
    for adapter in &targets {
        events.diagnostic(&format!(
            "Physical hotspot target: {:?}",
            adapter.NetworkAdapterId()
        ));
    }
    Ok(targets)
}

pub(super) fn select_connection(
    events: &Status,
    stop: &AtomicBool,
) -> Result<Selected<ConnectionProfile, NetworkAdapter, Manager>, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err("Setup cancelled".into());
        }
        let candidates = profiles(events);
        let selected = selection::select(
            &candidates,
            || wifi_targets(events),
            |profile, target| {
                if stop.load(Ordering::Relaxed) {
                    return Err("Setup cancelled".into());
                }
                events.diagnostic(&format!(
                    "Opening hotspot manager: upstream={:?}; target={:?}",
                    profile_key(profile),
                    target.map(|adapter| adapter.NetworkAdapterId())
                ));
                let manager = match target {
                    Some(adapter) => {
                        Manager::CreateFromConnectionProfileWithTargetAdapter(profile, adapter)
                    }
                    None => Manager::CreateFromConnectionProfile(profile),
                }
                .map_err(|e| e.to_string())?;
                let state = manager
                    .TetheringOperationalState()
                    .map_err(|e| e.to_string())?;
                if state == TetheringOperationalState::Unknown {
                    return Err("Windows cannot determine the Mobile Hotspot state".into());
                }
                events.diagnostic(&format!("Hotspot manager opened; state={state:?}"));
                Ok(manager)
            },
            |message| events.diagnostic(message),
        );
        match selected {
            Ok(selected) => return Ok(selected),
            Err(error) => {
                if stop.load(Ordering::Relaxed) {
                    return Err("Setup cancelled".into());
                }
                let restricted = !candidates.is_empty()
                    && candidates
                        .iter()
                        .all(|candidate| !matches!(candidate.capability, Some(0 | 2 | 6) | None));
                if restricted || Instant::now() >= deadline {
                    return Err(error);
                }
                events.diagnostic(
                    "Waiting for Internet profiles and Wi-Fi adapters to finish initializing...",
                );
                thread::sleep(Duration::from_millis(500));
            }
        }
    }
}
