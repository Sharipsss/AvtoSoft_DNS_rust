//! Desktop WLAN radio control; does not request location or scan for networks.
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    mem::{offset_of, size_of},
    thread,
    time::{Duration, Instant},
};
use windows::{
    Win32::{Foundation::HANDLE, NetworkManagement::WiFi::*},
    core::GUID,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    pub interface: String,
    pub phy: u32,
}

struct Wifi(HANDLE);
struct Allocation(*mut c_void);
impl Drop for Allocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WlanFreeMemory(self.0) };
        }
    }
}
impl Drop for Wifi {
    fn drop(&mut self) {
        unsafe { WlanCloseHandle(self.0, None) };
    }
}

fn status(code: u32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!(
            "Windows Wi-Fi: {}",
            std::io::Error::from_raw_os_error(code as i32)
        ))
    }
}

impl Wifi {
    fn open() -> Result<Self, String> {
        let mut handle = HANDLE::default();
        let mut version = 0;
        status(unsafe { WlanOpenHandle(2, None, &mut version, &mut handle) })?;
        Ok(Self(handle))
    }

    fn interfaces(&self) -> Result<Vec<GUID>, String> {
        let mut list = std::ptr::null_mut();
        status(unsafe { WlanEnumInterfaces(self.0, None, &mut list) })?;
        let _allocation = Allocation(list.cast());
        if list.is_null() {
            return Err("Windows returned no Wi-Fi interface list".into());
        }
        // WLAN owns this variable-length allocation and supplies its item count.
        let count = unsafe { (*list).dwNumberOfItems } as usize;
        if count > 4096 {
            return Err("Invalid Windows Wi-Fi interface count".into());
        }
        let items = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!((*list).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>(),
                count,
            )
        };
        Ok(items.iter().map(|item| item.InterfaceGuid).collect())
    }

    fn states(&self, interface: &GUID) -> Result<Vec<WLAN_PHY_RADIO_STATE>, String> {
        let mut bytes = 0;
        let mut data = std::ptr::null_mut();
        status(unsafe {
            WlanQueryInterface(
                self.0,
                interface,
                wlan_intf_opcode_radio_state,
                None,
                &mut bytes,
                &mut data,
                None,
            )
        })?;
        let _allocation = Allocation(data);
        if data.is_null() || (bytes as usize) < size_of::<u32>() {
            return Err("Invalid Windows Wi-Fi radio state".into());
        }
        let state = data.cast::<WLAN_RADIO_STATE>();
        let count = unsafe { (*state).dwNumberOfPhys } as usize;
        if count > 64
            || (bytes as usize)
                < offset_of!(WLAN_RADIO_STATE, PhyRadioState)
                    + count * size_of::<WLAN_PHY_RADIO_STATE>()
        {
            return Err("Truncated Windows Wi-Fi radio state".into());
        }
        let items = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!((*state).PhyRadioState).cast::<WLAN_PHY_RADIO_STATE>(),
                count,
            )
        };
        Ok(items.to_vec())
    }
}

/// No changes are needed if a usable Wi-Fi radio is already on. Otherwise select
/// one adapter and enable only its software-disabled, hardware-enabled PHYs.
pub(super) fn plan() -> Result<Vec<Change>, String> {
    let wifi = Wifi::open()?;
    let mut candidate = Vec::new();
    for interface in wifi.interfaces()? {
        let states = wifi.states(&interface)?;
        if states.iter().any(|s| {
            s.dot11HardwareRadioState == dot11_radio_state_on
                && s.dot11SoftwareRadioState == dot11_radio_state_on
        }) {
            return Ok(Vec::new());
        }
        if candidate.is_empty() {
            candidate = states
                .iter()
                .filter(|s| {
                    s.dot11HardwareRadioState == dot11_radio_state_on
                        && s.dot11SoftwareRadioState == dot11_radio_state_off
                })
                .map(|s| Change {
                    interface: format!("{interface:?}"),
                    phy: s.dwPhyIndex,
                })
                .collect();
        }
    }
    if candidate.is_empty() {
        Err("No available Wi-Fi radio can be enabled. A hardware switch, disabled adapter or system policy may be blocking it.".into())
    } else {
        Ok(candidate)
    }
}

pub(super) fn interface_ids() -> Result<Vec<GUID>, String> {
    Wifi::open()?.interfaces()
}

pub(super) fn set(change: &Change, enabled: bool) -> Result<(), String> {
    let wifi = Wifi::open()?;
    let interface = GUID::try_from(change.interface.as_str()).map_err(|e| e.to_string())?;
    let target = if enabled {
        dot11_radio_state_on
    } else {
        dot11_radio_state_off
    };
    let state = WLAN_PHY_RADIO_STATE {
        dwPhyIndex: change.phy,
        dot11SoftwareRadioState: target,
        ..Default::default()
    };
    status(unsafe {
        WlanSetInterface(
            wifi.0,
            &interface,
            wlan_intf_opcode_radio_state,
            size_of::<WLAN_PHY_RADIO_STATE>() as u32,
            (&state as *const WLAN_PHY_RADIO_STATE).cast(),
            None,
        )
    })?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if wifi.states(&interface)?.iter().any(|s| {
            s.dwPhyIndex == change.phy
                && s.dot11SoftwareRadioState == target
                && (!enabled || s.dot11HardwareRadioState == dot11_radio_state_on)
        }) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Windows Wi-Fi radio did not reach the requested state".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "requires a real Windows Wi-Fi adapter; reads state without changing it"]
    fn reads_native_radio_state_without_mutation() {
        let planned = super::plan().expect("read the local Wi-Fi radio state");
        println!(
            "Software-disabled Wi-Fi PHYs that would be enabled: {}",
            planned.len()
        );
    }
}
