use serde::Deserialize;
use std::{collections::BTreeMap, net::Ipv4Addr, time::Duration};

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: Ipv4Addr,
    pub port: u16,
    pub upstream: Ipv4Addr,
    pub upstream_port: u16,
    pub timeout_seconds: f64,
    pub log_file: Option<String>,
    pub records: BTreeMap<String, Ipv4Addr>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: Ipv4Addr::UNSPECIFIED,
            port: 53,
            upstream: Ipv4Addr::new(8, 8, 8, 8),
            upstream_port: 53,
            timeout_seconds: 3.0,
            log_file: None,
            records: BTreeMap::new(),
        }
    }
}

impl Config {
    /// Compiled into the executable. No filesystem, CLI or environment overrides.
    pub fn embedded() -> Result<Self, String> {
        let mut config: Self = serde_json::from_str(include_str!("../assets/config.json"))
            .map_err(|e| format!("Invalid embedded configuration: {e}"))?;
        config.validate()?;
        let mut records = BTreeMap::new();
        for (name, ip) in config.records {
            let name = name.to_ascii_lowercase();
            if records.insert(name.clone(), ip).is_some() {
                return Err(format!("Duplicate hostname (case-insensitive): {name}"));
            }
        }
        config.records = records;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.timeout_seconds.is_finite()
            || self.timeout_seconds <= 0.0
            || self.timeout_seconds > 60.0
        {
            return Err("timeout_seconds must be greater than zero and at most 60".into());
        }
        if self.upstream_port == 0 || self.upstream.is_unspecified() || self.upstream.is_multicast()
        {
            return Err("Configure a valid upstream IPv4 address and nonzero port".into());
        }
        if self.upstream_port == self.port
            && (self.upstream == self.listen
                || self.listen.is_unspecified() && self.upstream.is_loopback())
        {
            return Err("The upstream resolver must not point back to this relay".into());
        }
        for name in self.records.keys() {
            if name.len() > 253
                || name
                    .split('.')
                    .any(|label| label.is_empty() || label.len() > 63 || !label.is_ascii())
            {
                return Err(format!("Invalid static hostname: {name}"));
            }
        }
        Ok(())
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs_f64(self.timeout_seconds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_configuration_matches_production_settings() {
        let config = Config::embedded().unwrap();
        assert_eq!(config.listen, Ipv4Addr::new(192, 168, 137, 1));
        assert_eq!(config.port, 53);
        assert_eq!(config.upstream, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(config.upstream_port, 53);
        assert_eq!(config.timeout_seconds, 3.0);
        assert_eq!(config.log_file.as_deref(), Some("dns_relay.log"));
        assert_eq!(config.records.len(), 10);
        for name in [
            "oneoss-ecu.geely.com",
            "oneos.geely.com",
            "oneos-uat.geely.com",
            "oneos-sit.geely-test.com",
            "oneos-ecu-sits.geely-test.com",
            "oneos-test.geely-test.com",
            "oneos-dev.geely-test.com",
            "api.xchanger.cn",
            "oneoss-ecu-mqtt.geely.com",
            "emqx-mqtt-test.geely-test.com",
        ] {
            assert_eq!(config.records[name], Ipv4Addr::new(78, 140, 252, 109));
        }
    }
}
