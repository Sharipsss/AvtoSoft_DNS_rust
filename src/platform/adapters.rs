//! Interface identity is independent of localized names and changing ifIndex values.
use windows::{
    Win32::{
        NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_ROW2},
        NetworkManagement::Ndis::IfOperStatusUp,
    },
    core::GUID,
};

#[derive(Clone, Debug)]
pub(super) struct Adapter {
    pub id: String,
    pub index: u32,
    pub alias: String,
    pub up: bool,
    pub virtual_wifi: bool,
}

pub(super) fn canonical(id: &str) -> Result<String, String> {
    let id = id
        .strip_prefix('{')
        .and_then(|id| id.strip_suffix('}'))
        .unwrap_or(id);
    GUID::try_from(id)
        .map(|id| format!("{id:?}"))
        .map_err(|e| e.to_string())
}

pub(super) fn list() -> Result<Vec<Adapter>, String> {
    let physical = super::wifi::interface_ids().unwrap_or_default();
    let mut table = std::ptr::null_mut();
    let code = unsafe { GetIfTable2(&mut table) };
    if code.0 != 0 {
        return Err(std::io::Error::from_raw_os_error(code.0 as i32).to_string());
    }
    if table.is_null() {
        return Err("Windows returned no interface table".into());
    }
    // IP Helper owns this variable-length allocation until FreeMibTable.
    let result = unsafe {
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>(),
            (*table).NumEntries as usize,
        );
        rows.iter()
            .map(|row| Adapter {
                id: format!("{:?}", row.InterfaceGuid),
                index: row.InterfaceIndex,
                alias: String::from_utf16_lossy(
                    &row.Alias[..row
                        .Alias
                        .iter()
                        .position(|c| *c == 0)
                        .unwrap_or(row.Alias.len())],
                ),
                up: row.OperStatus == IfOperStatusUp,
                // HardwareInterface is also set on some virtual WLAN miniports.
                // Exclude NDIS filter rows and the physical WLAN interfaces instead.
                virtual_wifi: row.Type == 71
                    && row.InterfaceAndOperStatusFlags._bitfield & 2 == 0
                    && !physical.contains(&row.InterfaceGuid),
            })
            .collect()
    };
    unsafe { FreeMibTable(table.cast()) };
    Ok(result)
}

pub(super) fn hotspot(
    current: &[Adapter],
    previous_up: &[String],
    existing_private: &[String],
    started: bool,
) -> Result<Option<Adapter>, String> {
    let candidates: Vec<_> = current
        .iter()
        .filter(|adapter| adapter.up && adapter.virtual_wifi)
        .collect();
    let newly_up: Vec<_> = candidates
        .iter()
        .filter(|adapter| !previous_up.contains(&adapter.id))
        .collect();
    if newly_up.len() == 1 {
        return Ok(Some((**newly_up[0]).clone()));
    }
    let already_shared: Vec<_> = candidates
        .iter()
        .filter(|adapter| existing_private.contains(&adapter.id))
        .collect();
    if already_shared.len() == 1 {
        return Ok(Some((**already_shared[0]).clone()));
    }
    if !started && candidates.len() == 1 {
        return Ok(Some(candidates[0].clone()));
    }
    if newly_up.len() > 1 || candidates.len() > 1 {
        return Err("Cannot identify the hotspot adapter safely: multiple virtual Wi-Fi interfaces are active".into());
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn com_braced_and_native_guids_have_the_same_identity() {
        assert_eq!(
            canonical("{52ebb305-a813-43c5-b3b2-bc04434a41cc}").unwrap(),
            "52EBB305-A813-43C5-B3B2-BC04434A41CC"
        );
        assert!(canonical("{52ebb305-a813-43c5-b3b2-bc04434a41cc").is_err());
    }
    fn a(id: &str, virtual_wifi: bool, up: bool) -> Adapter {
        Adapter {
            id: id.into(),
            index: 1,
            alias: "Localized arbitrary name".into(),
            virtual_wifi,
            up,
        }
    }
    #[test]
    fn wrong_ethernet_sharing_and_old_miracast_port_do_not_win_over_new_hotspot() {
        let current = [
            a("ethernet", false, true),
            a("display", true, true),
            a("hotspot", true, true),
        ];
        let selected = hotspot(&current, &["display".into()], &["ethernet".into()], true)
            .unwrap()
            .unwrap();
        assert_eq!(selected.id, "hotspot");
        assert!(
            hotspot(&current[1..2], &["display".into()], &[], true)
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn ambiguous_ports_are_rejected_and_preexisting_hotspot_can_be_reused() {
        assert!(
            hotspot(
                &[a("one", true, true), a("two", true, true)],
                &[],
                &[],
                true
            )
            .is_err()
        );
        assert_eq!(
            hotspot(&[a("manual", true, true)], &["manual".into()], &[], false)
                .unwrap()
                .unwrap()
                .id,
            "manual"
        );
    }
}
