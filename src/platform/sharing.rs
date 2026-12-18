//! Internet Connection Sharing: journal first, then a scoped public/private rebind.
use super::{adapters, ipv4_backup};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use windows::{
    Win32::{
        NetworkManagement::WindowsFirewall::*,
        System::{
            Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IDispatch},
            Ole::IEnumVARIANT,
            Variant::VARIANT,
        },
    },
    core::{IUnknown, Interface},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Role {
    Public,
    Private,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub id: String,
    pub role: Option<Role>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    name: String,
    protocol: u8,
    external: i32,
    internal: i32,
    target: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Backup {
    pub before: Binding,
    pub after: Option<Role>,
    pub ipv4: Option<ipv4_backup::Backup>,
    mappings: Vec<Mapping>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    pub connections: Vec<Backup>,
}

pub(super) struct Baseline {
    pub bindings: Vec<Binding>,
    backups: BTreeMap<String, Backup>,
}

impl Journal {
    pub fn validate(&self) -> Result<(), String> {
        let mut ids = std::collections::BTreeSet::new();
        if self.connections.is_empty() || self.connections.len() > 128 {
            return Err("Invalid sharing recovery journal".into());
        }
        for backup in &self.connections {
            if adapters::canonical(&backup.before.id)? != backup.before.id
                || !ids.insert(&backup.before.id)
            {
                return Err("Invalid or duplicate sharing recovery adapter".into());
            }
            if let Some(ipv4) = &backup.ipv4 {
                ipv4.validate()?;
            }
        }
        Ok(())
    }
    pub fn apply(
        &self,
        mut set: impl FnMut(&str, Option<Role>) -> Result<(), String>,
    ) -> Result<(), String> {
        self.validate()?;
        apply_roles(
            &self
                .connections
                .iter()
                .map(|backup| Binding {
                    id: backup.before.id.clone(),
                    role: backup.after,
                })
                .collect::<Vec<_>>(),
            &mut set,
        )
    }
}

pub(super) struct Sharing {
    manager: INetSharingManager,
}

fn variants(unknown: IUnknown) -> windows::core::Result<Vec<IUnknown>> {
    let enumeration: IEnumVARIANT = unknown.cast()?;
    let mut result = Vec::new();
    loop {
        let mut values = [VARIANT::default()];
        let mut fetched = 0;
        unsafe {
            enumeration.Next(&mut values, &mut fetched).ok()?;
        }
        if fetched == 0 {
            return Ok(result);
        }
        let value = IUnknown::try_from(&values[0])
            .or_else(|_| IDispatch::try_from(&values[0]).and_then(|value| value.cast()))?;
        result.push(value);
    }
}

impl Sharing {
    pub fn baseline(&self, adapters: &[adapters::Adapter]) -> Result<Baseline, String> {
        let bindings = self.bindings()?;
        let dump = ipv4_backup::netsh(&["dump".into()])?;
        let mut backups = BTreeMap::new();
        for binding in &bindings {
            let adapter = adapters.iter().find(|adapter| adapter.id == binding.id);
            let ipv4 = if binding.role == Some(Role::Private) {
                Some(ipv4_backup::Backup::capture(
                    adapter.ok_or("Original sharing adapter is unavailable")?,
                    &dump,
                )?)
            } else if let Some(adapter) = adapter.filter(|adapter| adapter.virtual_wifi) {
                // A dormant virtual port may not yet have TCP/IP bound to it.
                ipv4_backup::Backup::capture(adapter, &dump).ok()
            } else {
                None
            };
            backups.insert(
                binding.id.clone(),
                self.backup(binding, binding.role, ipv4)
                    .map_err(|e| format!("Back up sharing {}: {e}", binding.id))?,
            );
        }
        Ok(Baseline { bindings, backups })
    }

    pub fn journal(
        &self,
        baseline: &Baseline,
        public: &str,
        private: &str,
        force: bool,
    ) -> Result<Option<Journal>, String> {
        let current = self.bindings()?;
        let planned = plan(&baseline.bindings, &current, public, private, force)?;
        if planned.is_empty() {
            return Ok(None);
        }
        let adapters = adapters::list()?;
        let dump = ipv4_backup::netsh(&["dump".into()])?;
        let mut connections = Vec::new();
        for (before, after) in planned {
            let mut backup = match baseline.backups.get(&before.id) {
                Some(backup) => backup.clone(),
                None => self.backup(&before, after, None)?,
            };
            backup.after = after;
            if (before.role == Some(Role::Private) || after == Some(Role::Private))
                && backup.ipv4.is_none()
            {
                let adapter = adapters
                    .iter()
                    .find(|adapter| adapter.id == before.id)
                    .ok_or("Sharing adapter unavailable during IPv4 backup")?;
                backup.ipv4 = Some(ipv4_backup::Backup::capture(adapter, &dump)?);
            }
            connections.push(backup);
        }
        let journal = Journal { connections };
        journal.validate()?;
        Ok(Some(journal))
    }
    pub fn open() -> Result<Self, String> {
        Ok(Self {
            manager: unsafe { CoCreateInstance(&NetSharingManager, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| e.to_string())?,
        })
    }
    fn configurations(&self) -> Result<Vec<(Binding, INetSharingConfiguration)>, String> {
        unsafe {
            let objects = variants(
                self.manager
                    .EnumEveryConnection()
                    .and_then(|all| all._NewEnum())
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            objects
                .into_iter()
                .map(|object| {
                    let connection: INetConnection = object.cast().map_err(|e| e.to_string())?;
                    let props = self
                        .manager
                        .get_NetConnectionProps(&connection)
                        .map_err(|e| e.to_string())?;
                    let id =
                        adapters::canonical(&props.Guid().map_err(|e| e.to_string())?.to_string())?;
                    let config = self
                        .manager
                        .get_INetSharingConfigurationForINetConnection(&connection)
                        .map_err(|e| e.to_string())?;
                    let role = if config
                        .SharingEnabled()
                        .map_err(|e| e.to_string())?
                        .as_bool()
                    {
                        match config.SharingConnectionType().map_err(|e| e.to_string())? {
                            ICSSHARINGTYPE_PUBLIC => Some(Role::Public),
                            ICSSHARINGTYPE_PRIVATE => Some(Role::Private),
                            _ => return Err("Windows returned an unknown sharing role".into()),
                        }
                    } else {
                        None
                    };
                    Ok((Binding { id, role }, config))
                })
                .collect()
        }
    }
    pub fn bindings(&self) -> Result<Vec<Binding>, String> {
        Ok(self
            .configurations()?
            .into_iter()
            .map(|(binding, _)| binding)
            .collect())
    }
    fn config(&self, id: &str) -> Result<INetSharingConfiguration, String> {
        self.configurations()?.into_iter().find(|(binding, _)| binding.id == id).map(|(_, config)| config)
            .ok_or_else(|| format!("Sharing connection {id} is unavailable; reconnect its adapter and tap DNS again"))
    }
    fn mappings(&self, id: &str) -> Result<Vec<(Mapping, INetSharingPortMapping)>, String> {
        unsafe {
            let all = self
                .config(id)?
                .get_EnumPortMappings(ICSSC_DEFAULT)
                .and_then(|all| all._NewEnum())
                .map_err(|e| e.to_string())?;
            variants(all)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|object| {
                    let mapping: INetSharingPortMapping =
                        object.cast().map_err(|e| e.to_string())?;
                    let p = mapping.Properties().map_err(|e| e.to_string())?;
                    Ok((
                        Mapping {
                            name: p.Name().map_err(|e| e.to_string())?.to_string(),
                            protocol: p.IPProtocol().map_err(|e| e.to_string())?,
                            external: p.ExternalPort().map_err(|e| e.to_string())?,
                            internal: p.InternalPort().map_err(|e| e.to_string())?,
                            target: p.TargetName().map_err(|e| e.to_string())?.to_string(),
                        },
                        mapping,
                    ))
                })
                .collect()
        }
    }
    pub fn backup(
        &self,
        before: &Binding,
        after: Option<Role>,
        ipv4: Option<ipv4_backup::Backup>,
    ) -> Result<Backup, String> {
        let mut mappings = Vec::new();
        if before.role.is_some() {
            for (key, mapping) in self.mappings(&before.id)? {
                if unsafe { mapping.Properties().and_then(|p| p.Enabled()) }
                    .map_err(|e| e.to_string())?
                    .as_bool()
                {
                    mappings.push(key);
                }
            }
        }
        Ok(Backup {
            before: before.clone(),
            after,
            ipv4,
            mappings,
        })
    }
    pub fn set_role(&self, id: &str, role: Option<Role>) -> Result<(), String> {
        let current = self
            .bindings()?
            .into_iter()
            .find(|binding| binding.id == id);
        if current.is_none() && role.is_none() {
            return Ok(());
        }
        let current = current.and_then(|binding| binding.role);
        if current == role {
            return Ok(());
        }
        let config = self.config(id)?;
        unsafe {
            match role {
                None => config.DisableSharing(),
                Some(Role::Public) => config.EnableSharing(ICSSHARINGTYPE_PUBLIC),
                Some(Role::Private) => config.EnableSharing(ICSSHARINGTYPE_PRIVATE),
            }
            .map_err(|e| format!("Sharing {id} -> {role:?}: {e}"))
        }
    }
    pub fn restore(&self, journal: &Journal) -> Result<(), String> {
        journal.validate()?;
        apply_roles(
            &journal
                .connections
                .iter()
                .map(|backup| backup.before.clone())
                .collect::<Vec<_>>(),
            |id, role| self.set_role(id, role),
        )?;
        for backup in &journal.connections {
            if let Some(ipv4) = &backup.ipv4 {
                ipv4.restore(&backup.before.id)?;
            }
            if !backup.mappings.is_empty() {
                let available = self.mappings(&backup.before.id)?;
                for key in &backup.mappings {
                    let (_, mapping) = available.iter().find(|(candidate, _)| candidate == key)
                        .ok_or("Cannot restore an original ICS port mapping; recovery journal retained")?;
                    unsafe { mapping.Enable() }.map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    }
}

/// Capture original roles even if WinRT changes ICS while starting the radio.
pub(super) fn plan(
    original: &[Binding],
    current: &[Binding],
    public: &str,
    private: &str,
    force_private: bool,
) -> Result<Vec<(Binding, Option<Role>)>, String> {
    if public == private {
        return Err("The upstream and hotspot adapters must be different interfaces".into());
    }
    if !current.iter().any(|b| b.id == public) || !current.iter().any(|b| b.id == private) {
        return Err("Windows did not expose both hotspot sharing connections".into());
    }
    let mut result = Vec::new();
    for now in current {
        let desired = if now.id == public {
            Some(Role::Public)
        } else if now.id == private {
            Some(Role::Private)
        } else if now.role.is_some() {
            None
        } else {
            continue;
        };
        if now.role != desired || (force_private && now.id == private) {
            let before = original
                .iter()
                .find(|b| b.id == now.id)
                .cloned()
                .unwrap_or(Binding {
                    id: now.id.clone(),
                    role: None,
                });
            result.push((before, desired));
        }
    }
    Ok(result)
}

pub(super) fn apply_roles(
    desired: &[Binding],
    mut set: impl FnMut(&str, Option<Role>) -> Result<(), String>,
) -> Result<(), String> {
    // Disable changed roles first; enabling Public can implicitly disable another Public.
    for binding in desired {
        set(&binding.id, None)?;
    }
    for role in [Role::Public, Role::Private] {
        for binding in desired.iter().filter(|binding| binding.role == Some(role)) {
            set(&binding.id, Some(role))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const UP: &str = "11111111-1111-1111-1111-111111111111";
    const ETH: &str = "22222222-2222-2222-2222-222222222222";
    const WIFI: &str = "33333333-3333-3333-3333-333333333333";
    fn binding(id: &str, role: Option<Role>) -> Binding {
        Binding {
            id: id.into(),
            role,
        }
    }
    #[test]
    fn ethernet_is_replaced_by_virtual_wifi_without_restarting_unchanged_upstream() {
        let before = vec![
            binding(UP, Some(Role::Public)),
            binding(ETH, Some(Role::Private)),
            binding(WIFI, None),
        ];
        let planned = plan(&before, &before, UP, WIFI, false).unwrap();
        assert_eq!(planned.len(), 2);
        assert!(!planned.iter().any(|(binding, _)| binding.id == UP));
        assert_eq!(
            planned
                .iter()
                .find(|(binding, _)| binding.id == ETH)
                .unwrap()
                .1,
            None
        );
        assert_eq!(
            planned
                .iter()
                .find(|(binding, _)| binding.id == WIFI)
                .unwrap()
                .1,
            Some(Role::Private)
        );
        let correct = vec![
            binding(UP, Some(Role::Public)),
            binding(WIFI, Some(Role::Private)),
        ];
        assert!(
            plan(&correct, &correct, UP, WIFI, false)
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn durable_backup_replays_after_partial_apply_failure() {
        let original = vec![binding(ETH, Some(Role::Private)), binding(WIFI, None)];
        let journal = Journal {
            connections: original
                .iter()
                .map(|before| Backup {
                    before: before.clone(),
                    after: if before.id == ETH {
                        None
                    } else {
                        Some(Role::Private)
                    },
                    ipv4: None,
                    mappings: Vec::new(),
                })
                .collect(),
        };
        let durable = serde_json::to_vec(&journal).unwrap();
        let mut actual: BTreeMap<_, _> = original
            .iter()
            .map(|binding| (binding.id.clone(), binding.role))
            .collect();
        assert!(
            journal
                .apply(|id, role| {
                    if id == WIFI && role.is_some() {
                        return Err(
                            "simulated failure after the original binding was removed".into()
                        );
                    }
                    actual.insert(id.into(), role);
                    Ok(())
                })
                .is_err()
        );
        let recovered: Journal = serde_json::from_slice(&durable).unwrap();
        apply_roles(
            &recovered
                .connections
                .iter()
                .map(|backup| backup.before.clone())
                .collect::<Vec<_>>(),
            |id, role| {
                actual.insert(id.into(), role);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(actual[ETH], Some(Role::Private));
        assert_eq!(actual[WIFI], None);
        // Cleanup may be retried after a crash at any point.
        apply_roles(&original, |id, role| {
            actual.insert(id.into(), role);
            Ok(())
        })
        .unwrap();
        assert_eq!(actual[ETH], Some(Role::Private));
    }
}
