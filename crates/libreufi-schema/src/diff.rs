use crate::{DeviceConfig, RoleConfig};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Subsystem {
    System,
    Ssh,
    Network,
    Wireless,
    Inform,
    Firewall,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DiffEntry {
    pub path: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub restarts_required: Vec<Subsystem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ConfigDiff {
    pub device_name: String,
    pub changed: bool,
    pub entries: Vec<DiffEntry>,
    pub restarts_required: Vec<Subsystem>,
}

impl ConfigDiff {
    pub fn format_human(&self) -> String {
        if !self.changed {
            return format!("{}: no changes", self.device_name);
        }
        let mut out = format!("{} ({} changes):\n", self.device_name, self.entries.len());
        for e in &self.entries {
            match (&e.old_value, &e.new_value) {
                (None, Some(n)) => out.push_str(&format!("  + {}: {}\n", e.path, n)),
                (Some(o), None) => out.push_str(&format!("  - {}: {}\n", e.path, o)),
                (Some(o), Some(n)) => out.push_str(&format!("  ~ {}: {} -> {}\n", e.path, o, n)),
                (None, None) => {}
            }
        }
        out
    }
}

fn classify_subsystem(path: &str) -> Subsystem {
    if path.starts_with("/ssh_") {
        Subsystem::Ssh
    } else if path.starts_with("/authority") || path.starts_with("/cfgversion") {
        Subsystem::Inform
    } else if path.starts_with("/networks")
        || path.starts_with("/mgmt_vlan")
        || path.starts_with("/role_config/ports")
    {
        Subsystem::Network
    } else if path.starts_with("/role_config/radios")
        || path.starts_with("/role_config/wlans")
        || path.starts_with("/role_config/mesh")
        || path.starts_with("/roaming_domain")
        || path.starts_with("/country")
    {
        Subsystem::Wireless
    } else if path.starts_with("/role_config/firewall_rules")
        || path.starts_with("/role_config/wan_interfaces")
        || path.starts_with("/role_config/wireguard_peers")
        || path.starts_with("/role_config/sqm_cake_mbps")
    {
        Subsystem::Firewall
    } else {
        Subsystem::System
    }
}

fn redact_if_secret(path: &str, v: &Value) -> String {
    let lower = path.to_ascii_lowercase();
    if lower.contains("passphrase")
        || lower.contains("radius_secret")
        || lower.contains("r0kh_key_hex")
        || lower.contains("r1kh_key_hex")
        || lower.contains("ft_wildcard_key_hex")
        || lower.contains("authkey")
    {
        if v.is_null() {
            "null".to_string()
        } else {
            "<redacted>".to_string()
        }
    } else {
        match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }
}

fn diff_values(path: &str, old: &Value, new: &Value, out: &mut Vec<DiffEntry>) {
    if old == new {
        return;
    }
    match (old, new) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys = BTreeSet::new();
            keys.extend(a.keys());
            keys.extend(b.keys());
            for k in keys {
                let child = format!("{path}/{k}");
                match (a.get(k), b.get(k)) {
                    (Some(av), Some(bv)) => diff_values(&child, av, bv, out),
                    (Some(av), None) => out.push(DiffEntry {
                        restarts_required: vec![classify_subsystem(&child)],
                        old_value: Some(redact_if_secret(&child, av)),
                        new_value: None,
                        path: child,
                    }),
                    (None, Some(bv)) => out.push(DiffEntry {
                        restarts_required: vec![classify_subsystem(&child)],
                        old_value: None,
                        new_value: Some(redact_if_secret(&child, bv)),
                        path: child,
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => out.push(DiffEntry {
            restarts_required: vec![classify_subsystem(path)],
            old_value: Some(redact_if_secret(path, old)),
            new_value: Some(redact_if_secret(path, new)),
            path: path.to_string(),
        }),
    }
}

pub fn diff_configs(old: &DeviceConfig, new: &DeviceConfig) -> ConfigDiff {
    let old_v = serde_json::to_value(old).unwrap_or(Value::Null);
    let new_v = serde_json::to_value(new).unwrap_or(Value::Null);
    let mut entries = Vec::new();
    diff_values("", &old_v, &new_v, &mut entries);
    // Deduplicate subsystems across all entries.
    let mut subs = BTreeSet::new();
    for e in &entries {
        for s in &e.restarts_required {
            subs.insert(*s);
        }
    }
    let changed = !entries.is_empty();
    let _ = matches!(new.role_config, RoleConfig::Ap { .. });
    ConfigDiff {
        device_name: new.device_name.clone(),
        changed,
        entries,
        restarts_required: subs.into_iter().collect(),
    }
}
