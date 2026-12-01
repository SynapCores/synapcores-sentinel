use crate::Guard;
use anyhow::{ensure, Result};
use ipnet::IpNet;
use sentinel_core::contains_ip;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelFeedEntry {
    pub prefix: IpNet,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedReplaceRequest {
    pub feed_replace: Vec<KernelFeedEntry>,
}

pub fn initialization_commands() -> Vec<Value> {
    let mut commands = Vec::new();
    for (name, kind, protocol) in [
        ("feed_v4", "ipv4_addr", "ip"),
        ("feed_v6", "ipv6_addr", "ip6"),
    ] {
        commands.push(json!({"add":{"set":{"family":"inet","table":"sentineld","name":name,"type":kind,"flags":["interval","timeout"],"size":100000}}}));
        for chain in ["input", "output"] {
            if chain == "output" && name == "feed_v4" {
                commands.push(json!({"add":{"chain":{"family":"inet","table":"sentineld","name":"output","type":"filter","hook":"output","prio":-10,"policy":"accept"}}}));
            }
            let field = if chain == "input" { "saddr" } else { "daddr" };
            commands.push(json!({"add":{"rule":{"family":"inet","table":"sentineld","chain":chain,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":field}},"right":format!("@{name}")}},{"counter":null},{"drop":null}],"comment":format!("sentineld {name} {chain} v2")}}}));
        }
    }
    commands
}

/// Reject bad input before building the atomic replacement. Skip entire ranges
/// overlapping any protected address, even when that reduces feed coverage.
pub fn validate_entries(
    guard: &Guard,
    entries: &[KernelFeedEntry],
    now_ms: u64,
) -> Result<Vec<KernelFeedEntry>> {
    ensure!(guard.config.intel.enabled, "kernel feeds disabled");
    ensure!(
        !entries.is_empty() && entries.len() <= guard.config.intel.max_total_entries.min(100000),
        "invalid feed snapshot size"
    );
    let mut unique: HashMap<IpNet, u64> = HashMap::new();
    let protected_nets: Vec<IpNet> = guard
        .config
        .allowlist
        .iter()
        .chain(guard.config.shared_sources.iter())
        .copied()
        .chain([
            "127.0.0.0/8".parse().expect("constant"),
            "::1/128".parse().expect("constant"),
            "0.0.0.0/8".parse().expect("constant"),
            "169.254.0.0/16".parse().expect("constant"),
            "224.0.0.0/4".parse().expect("constant"),
            "fe80::/10".parse().expect("constant"),
            "ff00::/8".parse().expect("constant"),
        ])
        .collect();
    for entry in entries {
        ensure!(
            entry.prefix.prefix_len()
                >= if entry.prefix.addr().is_ipv4() {
                    16
                } else {
                    32
                },
            "feed prefix exceeds independent width cap"
        );
        ensure!(
            entry.expires_at_ms <= now_ms.saturating_add(172800000),
            "feed lifetime exceeds 48 hours"
        );
        if entry.expires_at_ms <= now_ms {
            continue;
        }
        let network = entry.prefix.trunc();
        if protected_nets
            .iter()
            .any(|p| contains_ip(p, network.network()) || contains_ip(&network, p.network()))
            || guard.protected.iter().any(|ip| contains_ip(&network, *ip))
        {
            continue;
        }
        unique
            .entry(network)
            .and_modify(|expiry| *expiry = (*expiry).max(entry.expires_at_ms))
            .or_insert(entry.expires_at_ms);
    }
    let mut input: Vec<_> = unique.into_iter().collect();
    input.sort_by_key(|(prefix, _)| (prefix.prefix_len(), prefix.to_string()));
    let cap = guard.config.intel.max_total_entries.min(100000);
    let mut partition: HashMap<IpNet, u64> = HashMap::new();
    let mut coverage_v4 = 0u64;
    let mut coverage_v6 = 0u128;
    for (prefix, expiry) in input {
        let containing = (0..=prefix.prefix_len()).rev().find_map(|len| {
            let supernet = IpNet::new(prefix.network(), len).ok()?.trunc();
            partition.get(&supernet).copied().map(|ttl| (supernet, ttl))
        });
        if containing.is_none() {
            match prefix {
                IpNet::V4(net) => {
                    coverage_v4 = coverage_v4
                        .checked_add(1u64 << (32 - net.prefix_len()))
                        .ok_or_else(|| anyhow::anyhow!("IPv4 coverage overflow"))?;
                    ensure!(
                        coverage_v4 <= 1u64 << 26,
                        "kernel IPv4 feed coverage exceeds 67,108,864-address safety cap"
                    );
                }
                IpNet::V6(net) => {
                    coverage_v6 = coverage_v6
                        .checked_add(1u128 << (128 - net.prefix_len()))
                        .ok_or_else(|| anyhow::anyhow!("IPv6 coverage overflow"))?;
                    ensure!(
                        coverage_v6 <= 4096u128 << 96,
                        "kernel IPv6 feed coverage exceeds 4096 /32-slot safety cap"
                    );
                }
            }
        }
        if let Some((supernet, prior)) = containing {
            if prior >= expiry {
                continue;
            }
            partition.remove(&supernet);
            for sibling in subtract_prefix(supernet, prefix)? {
                ensure!(
                    partition.len() < cap,
                    "timed feed partition exceeds kernel cap"
                );
                partition.insert(sibling, prior);
            }
        }
        ensure!(
            partition.len() < cap,
            "timed feed partition exceeds kernel cap"
        );
        partition.insert(prefix, expiry);
    }
    let mut accepted: Vec<_> = partition
        .into_iter()
        .map(|(prefix, expires_at_ms)| KernelFeedEntry {
            prefix,
            expires_at_ms,
        })
        .collect();
    accepted.sort_by_key(|entry| entry.prefix.to_string());
    ensure!(
        !accepted.is_empty(),
        "no eligible live feed entries; existing elements retain kernel deadlines"
    );
    Ok(accepted)
}

/// Disjoint siblings cover supernet minus subnet, retaining the original TTL.
fn subtract_prefix(mut supernet: IpNet, subnet: IpNet) -> Result<Vec<IpNet>> {
    ensure!(
        supernet.contains(&subnet.network()) && supernet.prefix_len() <= subnet.prefix_len(),
        "invalid timed prefix partition"
    );
    let mut result = Vec::new();
    while supernet.prefix_len() < subnet.prefix_len() {
        let len = supernet.prefix_len() + 1;
        let (left, right) = match supernet {
            IpNet::V4(net) => {
                let base = u32::from(net.network());
                (
                    IpNet::new(std::net::Ipv4Addr::from(base).into(), len)?,
                    IpNet::new(
                        std::net::Ipv4Addr::from(base | (1u32 << (32 - len))).into(),
                        len,
                    )?,
                )
            }
            IpNet::V6(net) => {
                let base = u128::from(net.network());
                (
                    IpNet::new(std::net::Ipv6Addr::from(base).into(), len)?,
                    IpNet::new(
                        std::net::Ipv6Addr::from(base | (1u128 << (128 - len))).into(),
                        len,
                    )?,
                )
            }
        };
        if left.contains(&subnet.network()) {
            result.push(right);
            supernet = left;
        } else {
            result.push(left);
            supernet = right;
        }
    }
    Ok(result)
}

/// Exact coverage for a disjoint partition returned by validate_entries.
pub fn coverage_info(entries: &[KernelFeedEntry]) -> Value {
    let mut v4 = 0u64;
    let mut v6 = 0u128;
    for entry in entries {
        match entry.prefix {
            IpNet::V4(net) => v4 += 1u64 << (32 - net.prefix_len()),
            IpNet::V6(net) => v6 += 1u128 << (128 - net.prefix_len()),
        }
    }
    json!({"ipv4_addresses":v4,"ipv4_limit":1u64<<26,"ipv6_addresses":v6.to_string(),"ipv6_32_slots_ceil":((v6+((1u128<<96)-1))>>96)as u64,"ipv6_32_slots_limit":4096})
}

pub fn replacement(entries: &[KernelFeedEntry], now_ms: u64) -> Value {
    let mut commands = vec![
        json!({"flush":{"set":{"family":"inet","table":"sentineld","name":"feed_v4"}}}),
        json!({"flush":{"set":{"family":"inet","table":"sentineld","name":"feed_v6"}}}),
    ];
    for (name, v4) in [("feed_v4", true), ("feed_v6", false)] {
        let elems:Vec<_>=entries.iter().filter(|e|e.prefix.addr().is_ipv4()==v4).map(|entry|json!({"elem":{"val":{"prefix":{"addr":entry.prefix.network().to_string(),"len":entry.prefix.prefix_len()}},"timeout":((entry.expires_at_ms.saturating_sub(now_ms))/1000).max(1)}})).collect();
        if !elems.is_empty() {
            commands.push(json!({"add":{"element":{"family":"inet","table":"sentineld","name":name,"elem":elems}}}));
        }
    }
    json!({"nftables":commands})
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::Config;
    #[test]
    fn protected_overlaps_width_and_lifetime_are_enforced() {
        let mut config = Config::default();
        config.intel.enabled = true;
        config.allowlist.push("198.51.100.7/32".parse().unwrap());
        let guard = Guard::new(config, vec!["203.0.113.1".parse().unwrap()]);
        let now = 1000;
        let entry = |prefix: &str| KernelFeedEntry {
            prefix: prefix.parse().unwrap(),
            expires_at_ms: now + 60000,
        };
        assert!(validate_entries(&guard, &[entry("198.51.100.0/24")], now).is_err());
        assert!(validate_entries(&guard, &[entry("203.0.113.0/24")], now).is_err());
        assert!(validate_entries(&guard, &[entry("10.0.0.0/8")], now).is_err());
        let good = entry("192.0.2.0/24");
        assert_eq!(
            validate_entries(&guard, &[good.clone(), good.clone()], now)
                .unwrap()
                .len(),
            1
        );
        let doc = replacement(&[good], now).to_string();
        assert!(!doc.contains("blocked_v4"));
        assert!(!doc.contains("ruleset"));
    }
    #[test]
    fn longer_narrow_lifetime_survives_without_extending_broad_protection() {
        let mut config = Config::default();
        config.intel.enabled = true;
        let guard = Guard::new(config, vec![]);
        let now = 1000;
        let inputs = [
            KernelFeedEntry {
                prefix: "192.0.2.0/24".parse().unwrap(),
                expires_at_ms: 11000,
            },
            KernelFeedEntry {
                prefix: "192.0.2.44/32".parse().unwrap(),
                expires_at_ms: 61000,
            },
            KernelFeedEntry {
                prefix: "2001:db8::/120".parse().unwrap(),
                expires_at_ms: 11000,
            },
            KernelFeedEntry {
                prefix: "2001:db8::44/128".parse().unwrap(),
                expires_at_ms: 61000,
            },
        ];
        let partition = validate_entries(&guard, &inputs, now).unwrap();
        for index in 0..256u16 {
            for (ip, long) in [
                (format!("192.0.2.{index}"), index == 44),
                (format!("2001:db8::{index:x}"), index == 0x44),
            ] {
                let ip: std::net::IpAddr = ip.parse().unwrap();
                let matching = partition
                    .iter()
                    .filter(|entry| entry.prefix.contains(&ip))
                    .collect::<Vec<_>>();
                assert_eq!(matching.len(), 1);
                assert_eq!(matching[0].expires_at_ms, if long { 61000 } else { 11000 });
            }
        }
        assert!(partition.len() <= 18);
    }
    #[test]
    fn timed_partition_explosion_is_refused_before_kernel_mutation() {
        let mut config = Config::default();
        config.intel.enabled = true;
        config.intel.max_total_entries = 2;
        let guard = Guard::new(config, vec![]);
        let inputs = [
            KernelFeedEntry {
                prefix: "192.0.2.0/24".parse().unwrap(),
                expires_at_ms: 11000,
            },
            KernelFeedEntry {
                prefix: "192.0.2.44/32".parse().unwrap(),
                expires_at_ms: 61000,
            },
        ];
        assert!(validate_entries(&guard, &inputs, 1000)
            .unwrap_err()
            .to_string()
            .contains("partition exceeds"));
    }
    #[test]
    fn a_large_first_fetch_cannot_cover_most_of_the_internet() {
        let mut config = Config::default();
        config.intel.enabled = true;
        let guard = Guard::new(config, vec![]);
        let ipv4 = (1..=17)
            .flat_map(|first| {
                (0..64).map(move |second| KernelFeedEntry {
                    prefix: format!("{first}.{second}.0.0/16").parse().unwrap(),
                    expires_at_ms: 61000,
                })
            })
            .collect::<Vec<_>>();
        assert!(validate_entries(&guard, &ipv4, 1000)
            .unwrap_err()
            .to_string()
            .contains("coverage exceeds"));
        let ipv6 = (0..4097)
            .map(|i| KernelFeedEntry {
                prefix: format!("2001:{i:x}::/32").parse().unwrap(),
                expires_at_ms: 61000,
            })
            .collect::<Vec<_>>();
        assert!(validate_entries(&guard, &ipv6, 1000)
            .unwrap_err()
            .to_string()
            .contains("coverage exceeds"));
    }
}
