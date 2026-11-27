use super::PassiveHit;
use crate::httpx::Client;
use crate::util;
use serde_json::Value;

const ENDPOINT: &str = "https://api.criminalip.io/v1/domain/reports";

pub async fn fetch(client: &Client, domain: &str, key: &str, max_pages: u32) -> Option<PassiveHit> {
    let mut hit = PassiveHit::default();
    for offset in 0..max_pages {
        let url = format!("{ENDPOINT}?query={domain}&offset={offset}");
        let response = client
            .raw()
            .get(&url)
            .header("x-api-key", key)
            .header("Accept", "application/json")
            .send()
            .await
            .and_then(|r| r.error_for_status());
        let value: Value = match response {
            Ok(r) => match r.json().await {
                Ok(v) => v,
                Err(_) => break,
            },
            Err(_) => break,
        };
        let before = hit.pairs.len() + hit.ips.len() + hit.subdomains.len();
        walk(&value, domain, &mut hit);
        let after = hit.pairs.len() + hit.ips.len() + hit.subdomains.len();
        if after == before {
            break;
        }
    }
    Some(hit)
}

fn walk(value: &Value, domain: &str, hit: &mut PassiveHit) {
    match value {
        Value::Object(map) => {
            let mut local_host: Option<String> = None;
            let mut local_ip: Option<String> = None;
            for (k, v) in map {
                let key = k.to_ascii_lowercase();
                if let Value::String(s) = v {
                    if (key == "domain" || key == "main_domain" || key == "host")
                        && util::in_scope(s, domain)
                    {
                        local_host = Some(util::normalize_host(s));
                    }
                    if (key == "ip" || key == "ip_address" || key == "mapped_ip")
                        && util::is_valid_ip(s)
                    {
                        local_ip = Some(s.clone());
                    }
                } else {
                    walk(v, domain, hit);
                }
            }
            if local_host.is_some() || local_ip.is_some() {
                hit.record(local_host, local_ip);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk(item, domain, hit);
            }
        }
        _ => {}
    }
}
