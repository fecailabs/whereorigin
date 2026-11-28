use crate::httpx::Client;
use crate::providers::{self, ProviderDef};
use futures::stream::{FuturesUnordered, StreamExt};
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Clone)]
pub struct NetworkMap {
    entries: Vec<(IpNet, String)>,
}

impl NetworkMap {
    pub async fn build(provider_keys: &[String], client: &Client) -> Self {
        let defs: Vec<&ProviderDef> = provider_keys
            .iter()
            .filter_map(|k| providers::find(k))
            .collect();
        let mut tasks = FuturesUnordered::new();
        for def in defs {
            let client = client.clone();
            tasks.push(async move {
                let (v4, v6) = providers::provider_ranges(def, &client).await;
                (def.key.to_string(), v4, v6)
            });
        }
        let mut entries = Vec::new();
        while let Some((key, v4, v6)) = tasks.next().await {
            for net in v4.into_iter().chain(v6) {
                entries.push((net, key.clone()));
            }
        }
        Self { entries }
    }

    pub fn classify(&self, ip: &str) -> Option<&str> {
        let addr: IpAddr = ip.parse().ok()?;
        for (net, provider) in &self.entries {
            if net.contains(&addr) {
                return Some(provider);
            }
        }
        None
    }

    pub fn classify_addr(&self, addr: IpAddr) -> Option<&str> {
        for (net, provider) in &self.entries {
            if net.contains(&addr) {
                return Some(provider);
            }
        }
        None
    }

    pub fn is_provider_net(&self, candidate: &IpNet) -> bool {
        self.entries.iter().any(|(net, _)| match (net, candidate) {
            (IpNet::V4(a), IpNet::V4(b)) => a.contains(b),
            (IpNet::V6(a), IpNet::V6(b)) => a.contains(b),
            _ => false,
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> NetworkMap {
        NetworkMap {
            entries: vec![
                ("104.16.0.0/13".parse().unwrap(), "cloudflare".to_string()),
                ("2606:4700::/32".parse().unwrap(), "cloudflare".to_string()),
            ],
        }
    }

    #[test]
    fn classifies_known_range() {
        let m = map();
        assert_eq!(m.classify("104.16.5.5"), Some("cloudflare"));
        assert_eq!(m.classify("8.8.8.8"), None);
        assert_eq!(m.classify("2606:4700::1"), Some("cloudflare"));
    }

    #[test]
    fn detects_provider_subnet() {
        let m = map();
        assert!(m.is_provider_net(&"104.16.1.0/24".parse().unwrap()));
        assert!(!m.is_provider_net(&"203.0.113.0/24".parse().unwrap()));
    }

    fn offline_map() -> NetworkMap {
        let mut entries = Vec::new();
        for def in crate::providers::PROVIDERS {
            for raw in def.fallback4.iter().chain(def.fallback6.iter()) {
                if let Ok(net) = raw.parse::<IpNet>() {
                    entries.push((net, def.key.to_string()));
                }
            }
        }
        NetworkMap { entries }
    }

    #[test]
    fn every_fallback_range_parses_and_classifies() {
        let map = offline_map();
        for def in crate::providers::PROVIDERS {
            assert!(
                !def.fallback4.is_empty() || !def.fallback6.is_empty(),
                "provider {} has no fallback ranges",
                def.key
            );
            for raw in def.fallback4.iter().chain(def.fallback6.iter()) {
                let net: IpNet = raw
                    .parse()
                    .unwrap_or_else(|_| panic!("invalid range {raw} for {}", def.key));
                let sample = net.hosts().next().unwrap_or_else(|| net.network());
                assert!(
                    map.classify_addr(sample).is_some(),
                    "sample {sample} from {} did not classify",
                    def.key
                );
            }
        }
    }

    #[test]
    fn provider_keys_are_unique_and_underscore_free() {
        let keys = crate::providers::all_keys();
        let mut seen = std::collections::BTreeSet::new();
        for key in &keys {
            assert!(!key.contains('_'), "key {key} contains underscore");
            assert!(seen.insert(key.clone()), "duplicate provider key {key}");
        }
        assert_eq!(keys.len(), crate::providers::PROVIDERS.len());
        assert!(keys.len() >= 21);
    }
}
