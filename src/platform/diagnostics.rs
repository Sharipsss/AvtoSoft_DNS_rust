//! Read-only Windows address state and diagnostic socket ownership.
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use windows::Win32::{
    NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW,
        MIB_UNICASTIPADDRESS_TABLE,
    },
    Networking::WinSock::{AF_INET, IpDadStatePreferred},
};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct AddressState {
    pub interface: u32,
    pub preferred: bool,
    dad_state: i32,
    prefix_length: u8,
    skip_as_source: bool,
}

pub(super) fn address_state(address: Ipv4Addr) -> Result<Vec<AddressState>, String> {
    struct Table(*mut MIB_UNICASTIPADDRESS_TABLE);
    impl Drop for Table {
        fn drop(&mut self) {
            // The successful IP Helper call allocates this table; no row escapes it.
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
    let mut table = std::ptr::null_mut();
    // AF_INET guarantees all returned addresses use the IPv4 union member.
    let result = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) };
    if result.0 != 0 {
        return Err(format!(
            "Read hotspot IP state: {}",
            std::io::Error::from_raw_os_error(result.0 as i32)
        ));
    }
    if table.is_null() {
        return Err("Windows returned an empty IP address table pointer".into());
    }
    let table = Table(table);
    // Windows owns a variable-length table containing exactly NumEntries rows.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table.0).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut states = Vec::new();
    for row in rows {
        let ip = Ipv4Addr::from(unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
        if ip == address {
            states.push(AddressState {
                interface: row.InterfaceIndex,
                preferred: row.DadState == IpDadStatePreferred,
                dad_state: row.DadState.0,
                prefix_length: row.OnLinkPrefixLength,
                skip_as_source: row.SkipAsSource,
            });
        }
    }
    states.sort_by_key(|state| state.interface);
    Ok(states)
}

#[derive(Default)]
pub(super) struct StableAddress {
    since: Option<(u32, Instant)>,
}

impl StableAddress {
    pub fn observe(&mut self, interface: Option<u32>, now: Instant) -> bool {
        let Some(interface) = interface else {
            self.since = None;
            return false;
        };
        match self.since {
            Some((previous, since)) if previous == interface => {
                now.duration_since(since) >= Duration::from_secs(2)
            }
            _ => {
                self.since = Some((interface, now));
                false
            }
        }
    }
}

#[cfg(debug_assertions)]
mod owners {
    use std::{
        mem::{offset_of, size_of},
        net::SocketAddrV4,
    };
    use windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER},
            NetworkManagement::IpHelper::{
                GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
                UDP_TABLE_OWNER_PID,
            },
            Networking::WinSock::AF_INET,
            System::Threading::{
                OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW,
            },
        },
        core::PWSTR,
    };

    #[derive(Debug)]
    pub(super) struct Owner {
        pub address: SocketAddrV4,
        pub pid: u32,
        pub image: String,
    }

    fn process_image(pid: u32) -> String {
        // Read-only access; process command lines and credentials are not queried.
        unsafe {
            let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                Ok(handle) => handle,
                Err(error) => return format!("unavailable ({error})"),
            };
            let mut path = vec![0u16; 32768];
            let mut length = path.len() as u32;
            let result = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(path.as_mut_ptr()),
                &mut length,
            );
            let _ = CloseHandle(handle);
            match result {
                Ok(()) => String::from_utf16_lossy(&path[..length as usize]),
                Err(error) => format!("unavailable ({error})"),
            }
        }
    }

    pub(super) fn udp_owners(port: u16) -> Result<Vec<Owner>, String> {
        let mut size = 0;
        // The first call obtains the required size without reading an output buffer.
        let result = unsafe {
            GetExtendedUdpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if result != 0 && result != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(std::io::Error::from_raw_os_error(result as i32).to_string());
        }
        for _ in 0..4 {
            // u64 storage provides sufficient alignment for the native table and rows.
            let mut storage = vec![0u64; (size as usize).div_ceil(size_of::<u64>()).max(1)];
            size = (storage.len() * size_of::<u64>()) as u32;
            let result = unsafe {
                GetExtendedUdpTable(
                    Some(storage.as_mut_ptr().cast()),
                    &mut size,
                    false,
                    AF_INET.0 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if result == ERROR_INSUFFICIENT_BUFFER.0 {
                continue;
            }
            if result != 0 {
                return Err(std::io::Error::from_raw_os_error(result as i32).to_string());
            }
            let base = storage.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
            let count = unsafe { (*base).dwNumEntries } as usize;
            let offset = offset_of!(MIB_UDPTABLE_OWNER_PID, table);
            let end = count
                .checked_mul(size_of::<MIB_UDPROW_OWNER_PID>())
                .and_then(|bytes| bytes.checked_add(offset));
            if end.is_none_or(|end| end > size as usize || end > storage.len() * size_of::<u64>()) {
                return Err("Windows returned a truncated UDP owner table".into());
            }
            // Bounds were checked against the bytes filled by Windows above.
            let rows = unsafe {
                std::slice::from_raw_parts(
                    std::ptr::addr_of!((*base).table).cast::<MIB_UDPROW_OWNER_PID>(),
                    count,
                )
            };
            return Ok(rows
                .iter()
                .filter(|row| u16::from_be(row.dwLocalPort as u16) == port)
                .map(|row| Owner {
                    address: SocketAddrV4::new(row.dwLocalAddr.to_ne_bytes().into(), port),
                    pid: row.dwOwningPid,
                    image: process_image(row.dwOwningPid),
                })
                .collect());
        }
        Err("UDP listener table kept changing during inspection".into())
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn owner_table_identifies_a_real_bound_socket() {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = socket.local_addr().unwrap();
            let owners = super::udp_owners(address.port()).unwrap();
            let owner = owners
                .iter()
                .find(|owner| {
                    owner.pid == std::process::id()
                        && std::net::SocketAddr::V4(owner.address) == address
                })
                .expect("native table must identify the live socket and its PID");
            assert!(owner.image.to_lowercase().ends_with(".exe"));
        }
    }
}

#[cfg(debug_assertions)]
pub(super) fn log_network_state(
    logger: &crate::logging::Logger,
    config: &crate::config::Config,
    stage: &str,
) {
    logger.write(&format!(
        "{stage}: IP {} state={:?}",
        config.listen,
        address_state(config.listen)
    ));
    match owners::udp_owners(config.port) {
        Ok(owners) if owners.is_empty() => logger.write(&format!(
            "{stage}: no IPv4 UDP port {} listeners",
            config.port
        )),
        Ok(owners) => {
            for owner in owners {
                logger.write(&format!(
                    "{stage}: UDP {} PID={} image={}",
                    owner.address, owner.pid, owner.image
                ));
            }
        }
        Err(error) => logger.write(&format!("{stage}: cannot inspect UDP owners: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brief_address_appearance_and_interface_changes_restart_stability_wait() {
        let start = Instant::now();
        let mut ready = StableAddress::default();
        assert!(!ready.observe(Some(9), start));
        assert!(!ready.observe(None, start + Duration::from_millis(300)));
        assert!(!ready.observe(Some(9), start + Duration::from_secs(4)));
        assert!(!ready.observe(Some(9), start + Duration::from_secs(5)));
        assert!(ready.observe(Some(9), start + Duration::from_secs(6)));
        assert!(!ready.observe(Some(10), start + Duration::from_secs(7)));
        assert!(ready.observe(Some(10), start + Duration::from_secs(9)));
    }

    #[test]
    fn native_address_state_reports_preferred_loopback() {
        assert!(
            address_state(Ipv4Addr::LOCALHOST)
                .unwrap()
                .iter()
                .any(|state| state.preferred)
        );
    }
}
