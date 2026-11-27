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
}
