use super::PassiveHit;
use crate::httpx::Client;
use crate::util;
use serde::Deserialize;

const BASE: &str = "https://api.securitytrails.com/v1";

#[derive(Deserialize)]
struct SubdomainsResponse {
    #[serde(default)]
    subdomains: Vec<String>,
}

#[derive(Deserialize)]
struct HistoryResponse {
    #[serde(default)]
    records: Vec<HistoryRecord>,
}

#[derive(Deserialize)]
struct HistoryRecord {
    #[serde(default)]
    values: Vec<HistoryValue>,
}

#[derive(Deserialize)]
struct HistoryValue {
    ip: Option<String>,
}

pub async fn fetch(client: &Client, domain: &str, key: &str) -> Option<PassiveHit> {
    let mut hit = PassiveHit::default();

    let subs_url = format!("{BASE}/domain/{domain}/subdomains?apikey={key}");
    if let Ok(value) = client.get_json(&subs_url).await {
        if let Ok(parsed) = serde_json::from_value::<SubdomainsResponse>(value) {
            for label in parsed.subdomains {
                hit.subdomains
                    .insert(util::normalize_host(&format!("{label}.{domain}")));
            }
        }
    }

    let history_url = format!("{BASE}/history/{domain}/dns/a?apikey={key}");
    if let Ok(value) = client.get_json(&history_url).await {
        if let Ok(parsed) = serde_json::from_value::<HistoryResponse>(value) {
            for record in parsed.records {
                for v in record.values {
                    if let Some(ip) = v.ip {
                        if util::is_valid_ip(&ip) {
                            hit.record(Some(domain.to_string()), Some(ip));
                        }
                    }
                }
            }
        }
    }

    Some(hit)
}
