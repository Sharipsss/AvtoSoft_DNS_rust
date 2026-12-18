//! Restore only affected private interfaces; never execute a global netsh reset.
use super::adapters;
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::ERROR_FILE_NOT_FOUND,
        Globalization::{MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar},
        System::Registry::*,
    },
    core::PCWSTR,
};

const VALUES: &[&str] = &[
    "EnableDHCP",
    "IPAddress",
    "SubnetMask",
    "DefaultGateway",
    "DefaultGatewayMetric",
    "NameServer",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Value {
    name: String,
    kind: u32,
    bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Backup {
    values: Vec<Value>,
    commands: Vec<Vec<String>>,
}

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
fn key(id: &str, write: bool) -> Result<Key, String> {
    let id = adapters::canonical(id)?;
    let path = wide(&format!(
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{{{id}}}"
    ));
    let mut result = HKEY::default();
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            if write {
                KEY_QUERY_VALUE | KEY_SET_VALUE
            } else {
                KEY_QUERY_VALUE
            },
            &mut result,
        )
    };
    code.ok().map_err(|e| e.to_string())?;
    Ok(Key(result))
}

pub(super) fn netsh(args: &[String]) -> Result<Vec<u8>, String> {
    let system = std::env::var_os("SystemRoot").ok_or("Windows system directory unavailable")?;
    let mut child = Command::new(std::path::Path::new(&system).join("System32/netsh.exe"))
        .args(["interface", "ipv4"])
        .args(args)
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).map(|_| bytes)
    });
    let err = thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).map(|_| bytes)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out.join();
            let _ = err.join();
            return Err("IPv4 configuration command timed out".into());
        }
        thread::sleep(Duration::from_millis(50));
    };
    let output = out
        .join()
        .map_err(|_| "IPv4 output reader stopped")?
        .map_err(|e| e.to_string())?;
    let error = err
        .join()
        .map_err(|_| "IPv4 error reader stopped")?
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!(
            "IPv4 command failed ({status}): {} {}",
            String::from_utf8_lossy(&output),
            String::from_utf8_lossy(&error)
        ));
    }
    Ok(output)
}

fn decode(bytes: &[u8]) -> Vec<String> {
    let mut result = Vec::new();
    if let Ok(text) = std::str::from_utf8(bytes) {
        result.push(text.to_owned());
    }
    if bytes.starts_with(&[0xff, 0xfe]) {
        result.push(String::from_utf16_lossy(
            &bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect::<Vec<_>>(),
        ));
    }
    // netsh on legacy Windows can redirect OEM or ANSI output regardless of the console codepage.
    for codepage in [1, 0] {
        let count =
            unsafe { MultiByteToWideChar(codepage, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None) };
        if count > 0 {
            let mut text = vec![0u16; count as usize];
            if unsafe {
                MultiByteToWideChar(
                    codepage,
                    MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
                    bytes,
                    Some(&mut text),
                )
            } > 0
            {
                result.push(String::from_utf16_lossy(&text));
            }
        }
    }
    result
}

fn tokens(line: &str) -> Result<Vec<String>, String> {
    let mut result = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !token.is_empty() {
                    result.push(std::mem::take(&mut token));
                }
            }
            c => token.push(c),
        }
    }
    if quoted {
        return Err("Unclosed quote in IPv4 backup".into());
    }
    if !token.is_empty() {
        result.push(token);
    }
    Ok(result)
}

fn valid(command: &[String]) -> bool {
    if command.len() < 3 {
        return false;
    }
    let allowed: &[&str] = match (command[0].as_str(), command[1].as_str()) {
        ("set", "interface") => &[
            "interface",
            "forwarding",
            "advertise",
            "nud",
            "ignoredefaultroutes",
            "metric",
            "routerdiscovery",
        ],
        ("add" | "set", "address") => &[
            "name",
            "address",
            "mask",
            "gateway",
            "gwmetric",
            "type",
            "store",
            "source",
            "skipassource",
        ],
        ("add" | "set", "dnsservers") => {
            &["name", "source", "address", "index", "register", "validate"]
        }
        _ => return false,
    };
    let mut interfaces = 0;
    for argument in &command[2..] {
        let Some((key, value)) = argument.split_once('=') else {
            return false;
        };
        if !allowed.contains(&key) {
            return false;
        }
        if key == "name" || key == "interface" {
            if value != "@interface" {
                return false;
            }
            interfaces += 1;
        } else if value.is_empty()
            || !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".:/_-".contains(c))
        {
            return false;
        }
    }
    interfaces == 1
}

fn scoped(dump: &str, alias: &str) -> Result<Vec<Vec<String>>, String> {
    let mut result = Vec::new();
    for line in dump.lines() {
        let line = line.trim();
        if !line.starts_with("set ") && !line.starts_with("add ") {
            continue;
        }
        let mut command = tokens(line)?;
        let Some(index) = command
            .iter()
            .position(|s| s == &format!("name={alias}") || s == &format!("interface={alias}"))
        else {
            continue;
        };
        let key = command[index].split_once('=').unwrap().0;
        command[index] = format!("{key}=@interface");
        // Routes are not altered by ICS beyond the addresses/default gateways handled below.
        if command.get(1).is_some_and(|s| s == "route") {
            continue;
        }
        if !valid(&command) {
            return Err("Unsupported per-interface command in IPv4 backup".into());
        }
        result.push(command);
    }
    if result.is_empty() {
        return Err(format!(
            "No IPv4 backup commands found for interface {alias:?}"
        ));
    }
    Ok(result)
}

impl Backup {
    pub fn capture(adapter: &adapters::Adapter, dump: &[u8]) -> Result<Self, String> {
        let commands = decode(dump)
            .iter()
            .find_map(|text| scoped(text, &adapter.alias).ok())
            .ok_or_else(|| format!("Cannot decode scoped IPv4 backup for {:?}", adapter.alias))?;
        let key = key(&adapter.id, false)?;
        let mut values = Vec::new();
        for name in VALUES {
            let name_w = wide(name);
            let mut kind = REG_VALUE_TYPE(0);
            let mut size = 0;
            let code = unsafe {
                RegQueryValueExW(
                    key.0,
                    PCWSTR(name_w.as_ptr()),
                    None,
                    Some(&mut kind),
                    None,
                    Some(&mut size),
                )
            };
            let bytes = if code == ERROR_FILE_NOT_FOUND {
                None
            } else {
                code.ok().map_err(|e| e.to_string())?;
                if size > 65536 {
                    return Err("IPv4 registry value exceeds backup limit".into());
                }
                let mut bytes = vec![0u8; size as usize];
                unsafe {
                    RegQueryValueExW(
                        key.0,
                        PCWSTR(name_w.as_ptr()),
                        None,
                        Some(&mut kind),
                        Some(bytes.as_mut_ptr()),
                        Some(&mut size),
                    )
                }
                .ok()
                .map_err(|e| e.to_string())?;
                bytes.truncate(size as usize);
                Some(bytes)
            };
            values.push(Value {
                name: (*name).into(),
                kind: kind.0,
                bytes,
            });
        }
        let backup = Self { values, commands };
        backup.validate()?;
        Ok(backup)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.values.len() != VALUES.len()
            || self.commands.is_empty()
            || !self.commands.iter().all(|cmd| valid(cmd))
            || self.values.iter().enumerate().any(|(index, value)| {
                value.name != VALUES[index]
                    || value.bytes.as_ref().is_some_and(|data| {
                        data.len() > 65536
                            || ![REG_DWORD.0, REG_SZ.0, REG_MULTI_SZ.0].contains(&value.kind)
                    })
            })
        {
            return Err("Invalid scoped IPv4 recovery data".into());
        }
        // netsh `set address` cannot preserve SkipAsSource on the first static
        // address. Refuse this uncommon setup before altering any sharing state.
        let static_address = self.values[0]
            .bytes
            .as_ref()
            .is_some_and(|bytes| bytes == &[0, 0, 0, 0]);
        if static_address
            && self
                .commands
                .iter()
                .find(|cmd| cmd[1] == "address")
                .is_some_and(|cmd| cmd.iter().any(|arg| arg == "skipassource=true"))
        {
            return Err(
                "Cannot safely back up a primary IPv4 address with SkipAsSource enabled".into(),
            );
        }
        Ok(())
    }
    pub fn restore(&self, id: &str) -> Result<(), String> {
        self.validate()?;
        let adapter = adapters::list()?
            .into_iter()
            .find(|adapter| adapter.id == id)
            .ok_or("IPv4 recovery adapter is unavailable")?;
        let name = format!("name={}", adapter.index);
        netsh(&[
            "set".into(),
            "address".into(),
            name.clone(),
            "source=dhcp".into(),
        ])?;
        netsh(&[
            "set".into(),
            "dnsservers".into(),
            name,
            "source=dhcp".into(),
        ])?;
        let dhcp = self.values[0]
            .bytes
            .as_ref()
            .and_then(|b| b.get(..4))
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) != 0)
            .unwrap_or(true);
        let mut first_address = true;
        for saved in &self.commands {
            let mut command = saved.clone();
            for arg in &mut command {
                if let Some(key) = arg.strip_suffix("=@interface") {
                    *arg = format!("{key}={}", adapter.index);
                }
            }
            if !dhcp && first_address && command[1] == "address" {
                command[0] = "set".into();
                command.retain(|arg| !arg.starts_with("skipassource="));
                command.push("source=static".into());
                first_address = false;
            }
            if command[1] == "dnsservers" {
                command.retain(|arg| !arg.starts_with("validate="));
                command.push("validate=no".into());
            }
            netsh(&command)?;
        }
        // Preserve the original persistent settings too, including an unconfigured/APIPA
        // interface. DHCP leases are deliberately not copied or written back.
        let key = key(id, true)?;
        for value in &self.values {
            let name = wide(&value.name);
            let code = unsafe {
                match &value.bytes {
                    Some(bytes) => RegSetValueExW(
                        key.0,
                        PCWSTR(name.as_ptr()),
                        None,
                        REG_VALUE_TYPE(value.kind),
                        Some(bytes),
                    ),
                    None => RegDeleteValueW(key.0, PCWSTR(name.as_ptr())),
                }
            };
            if code != ERROR_FILE_NOT_FOUND {
                code.ok().map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_ipv4_dump_can_be_backed_up_without_changing_network() {
        let dump = netsh(&["dump".into()]).unwrap();
        let current = adapters::list().unwrap();
        let mut captured = 0;
        for adapter in current.iter().filter(|adapter| adapter.up) {
            if let Ok(backup) = Backup::capture(adapter, &dump) {
                backup.validate().unwrap();
                let restored: Backup =
                    serde_json::from_slice(&serde_json::to_vec(&backup).unwrap()).unwrap();
                restored.validate().unwrap();
                captured += 1;
            }
        }
        assert!(
            captured > 0,
            "Cannot capture any active Windows IPv4 interface"
        );
    }
    #[test]
    fn backup_never_replays_global_reset_or_another_adapters_commands() {
        let dump = "reset\nset global icmpredirects=enabled\nset interface interface=\"Hotspot & test\" forwarding=enabled\nadd address name=\"Hotspot & test\" address=192.168.137.1 mask=255.255.255.0\nadd address name=Other address=10.0.0.1 mask=255.0.0.0";
        let commands = scoped(dump, "Hotspot & test").unwrap();
        assert_eq!(commands.len(), 2);
        assert!(commands.iter().all(|c| valid(c)));
        assert!(!valid(&["reset".into(), "name=@interface".into()]));
        assert!(!valid(&[
            "set".into(),
            "address".into(),
            "name=Other".into(),
            "address=10.0.0.1".into()
        ]));
        assert!(!valid(&[
            "set".into(),
            "address".into(),
            "name=@interface".into(),
            "address=1.2.3.4\nreset".into()
        ]));
    }
}
