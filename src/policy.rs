use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub fs_read: Vec<PathBuf>,
    #[serde(default)]
    pub fs_write: Vec<PathBuf>,
    #[serde(default)]
    pub env: BTreeSet<String>,
    #[serde(default)]
    pub net: Option<NetPolicy>,
    #[serde(default)]
    pub net_outbound: Option<bool>,
    #[serde(default)]
    pub limits: Option<Limits>,
    #[serde(default)]
    pub wasi_preview2: bool,
    #[serde(default)]
    pub component: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum NetOutbound {
    Deny,
    Allow,
}

impl Default for NetOutbound {
    fn default() -> Self {
        Self::Deny
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetPolicy {
    #[serde(default)]
    pub outbound: NetOutbound,
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u64,
    #[serde(default = "default_fuel")]
    pub fuel: u64,
    #[serde(default = "default_wall_time_ms")]
    pub wall_time_ms: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
}

impl Limits {
    fn validate(&self) -> Result<()> {
        if self.memory_mb == 0 {
            return Err(anyhow!("limits.memory_mb must be greater than 0"));
        }
        if self.fuel == 0 {
            return Err(anyhow!("limits.fuel must be greater than 0"));
        }
        if self.wall_time_ms == 0 {
            return Err(anyhow!("limits.wall_time_ms must be greater than 0"));
        }
        if self.max_output_bytes == 0 {
            return Err(anyhow!("limits.max_output_bytes must be greater than 0"));
        }
        Ok(())
    }
}

fn default_memory_mb() -> u64 {
    256
}

fn default_fuel() -> u64 {
    10_000_000
}

fn default_wall_time_ms() -> u64 {
    5_000
}

fn default_max_output_bytes() -> u64 {
    1_048_576
}

impl Default for NetPolicy {
    fn default() -> Self {
        Self {
            outbound: NetOutbound::Deny,
            allow: Vec::new(),
        }
    }
}

impl Policy {
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let policy: Self = toml::from_str(raw).context("failed to parse policy TOML")?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy file: {}", path.display()))?;
        Self::from_toml_str(&raw)
    }

    pub fn effective_net(&self) -> NetPolicy {
        if let Some(net) = &self.net {
            net.clone()
        } else if let Some(legacy) = self.net_outbound {
            NetPolicy {
                outbound: if legacy {
                    NetOutbound::Allow
                } else {
                    NetOutbound::Deny
                },
                allow: Vec::new(),
            }
        } else {
            NetPolicy::default()
        }
    }

    fn validate(&self) -> Result<()> {
        if let Some(net) = &self.net {
            net.validate()?;
        }
        if let Some(limits) = &self.limits {
            limits.validate()?;
        }
        Ok(())
    }
}

impl NetPolicy {
    fn validate(&self) -> Result<()> {
        for entry in &self.allow {
            validate_allow_entry(entry)
                .with_context(|| format!("invalid net allow entry: {entry}"))?;
        }
        Ok(())
    }
}

fn validate_allow_entry(entry: &str) -> Result<()> {
    let (host, port) = entry
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("missing port"))?;
    if host.is_empty() {
        return Err(anyhow!("missing host"));
    }
    let _port = parse_port(port)?;

    if host.starts_with("*.") {
        let domain = &host[2..];
        if !is_valid_domain(domain, true) {
            return Err(anyhow!("invalid wildcard domain"));
        }
        return Ok(());
    }

    if parse_ipv4(host)?.is_some() {
        return Ok(());
    }

    if is_valid_domain(host, false) {
        return Ok(());
    }

    Err(anyhow!("invalid host"))
}

fn parse_port(port: &str) -> Result<u16> {
    if port.is_empty() {
        return Err(anyhow!("missing port"));
    }
    let parsed: u16 = port.parse().map_err(|_| anyhow!("invalid port"))?;
    if parsed == 0 {
        return Err(anyhow!("invalid port"));
    }
    Ok(parsed)
}

fn parse_ipv4(host: &str) -> Result<Option<[u8; 4]>> {
    let mut parts = host.split('.');
    let mut nums = [0u8; 4];
    for idx in 0..4 {
        let part = match parts.next() {
            Some(part) => part,
            None => return Ok(None),
        };
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return Ok(None);
        }
        let value: u8 = part.parse().map_err(|_| anyhow!("invalid ipv4"))?;
        nums[idx] = value;
    }
    if parts.next().is_some() {
        return Ok(None);
    }
    Ok(Some(nums))
}

fn is_valid_domain(domain: &str, require_dot: bool) -> bool {
    if domain.is_empty() {
        return false;
    }
    let mut labels = domain.split('.');
    let mut saw_dot = false;
    while let Some(label) = labels.next() {
        if label.is_empty() {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
        if labels.clone().next().is_some() {
            saw_dot = true;
        }
    }
    if require_dot {
        saw_dot
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{NetOutbound, Policy};

    #[test]
    fn parses_policy_with_defaults() {
        let parsed = Policy::from_toml_str("").expect("policy should parse");

        assert!(parsed.fs_read.is_empty());
        assert!(parsed.fs_write.is_empty());
        assert_eq!(parsed.env, BTreeSet::new());
        assert!(parsed.net.is_none());
        assert_eq!(parsed.net_outbound, None);
        assert!(parsed.limits.is_none());
        assert_eq!(parsed.effective_net().outbound, NetOutbound::Deny);
        assert!(!parsed.wasi_preview2);
        assert!(!parsed.component);
    }

    #[test]
    fn parses_policy_with_legacy_net_outbound() {
        let raw = r#"
fs_read = ["data", "config"]
fs_write = ["tmp"]
env = ["HOME", "USER"]
net_outbound = true
wasi_preview2 = true
component = true
"#;

        let parsed = Policy::from_toml_str(raw).expect("policy should parse");

        assert_eq!(parsed.fs_read.len(), 2);
        assert_eq!(parsed.fs_write.len(), 1);
        assert!(parsed.env.contains("HOME"));
        assert!(parsed.env.contains("USER"));
        assert_eq!(parsed.net_outbound, Some(true));
        assert_eq!(parsed.effective_net().outbound, NetOutbound::Allow);
        assert!(parsed.wasi_preview2);
        assert!(parsed.component);
    }

    #[test]
    fn parses_policy_with_net_table() {
        let raw = r#"
net = { outbound = "allow", allow = ["example.com:443", "*.example.com:8443", "127.0.0.1:80"] }
"#;

        let parsed = Policy::from_toml_str(raw).expect("policy should parse");
        let net = parsed.net.expect("net policy present");
        assert_eq!(net.outbound, NetOutbound::Allow);
        assert_eq!(net.allow.len(), 3);
    }

    #[test]
    fn rejects_invalid_net_allow_entries() {
        for entry in [
            "example.com",
            "*.com:443",
            "*.example.com",
            "example..com:443",
            "example.com:0",
            "999.999.999.999:443",
            "exa_mple.com:443",
            "*example.com:443",
        ] {
            let raw = format!("net = {{ outbound = \"allow\", allow = [\"{entry}\"] }}");
            let err = Policy::from_toml_str(&raw).expect_err("invalid net allow entry");
            let msg = format!("{err:#}");
            assert!(msg.contains("invalid net allow entry"), "{msg}");
        }
    }

    #[test]
    fn parses_limits_with_defaults() {
        let raw = "limits = {}";
        let parsed = Policy::from_toml_str(raw).expect("limits should parse");
        let limits = parsed.limits.expect("limits present");
        assert_eq!(limits.memory_mb, 256);
        assert_eq!(limits.fuel, 10_000_000);
        assert_eq!(limits.wall_time_ms, 5_000);
        assert_eq!(limits.max_output_bytes, 1_048_576);
    }

    #[test]
    fn rejects_zero_limits() {
        let raw = "limits = { memory_mb = 0 }";
        let err = Policy::from_toml_str(raw).expect_err("invalid limits");
        let msg = format!("{err:#}");
        assert!(msg.contains("limits.memory_mb"), "{msg}");
    }
}
