use super::PassiveHit;
use crate::httpx::Client;
use crate::util;
use base64::Engine;
use serde::Deserialize;
use serde_json::json;

const ENDPOINT: &str = "https://api.zoomeye.ai/v2/search";

#[derive(Deserialize)]
struct ZoomResponse {
    #[serde(default)]
    data: Vec<ZoomItem>,
}

#[derive(Deserialize)]
struct ZoomItem {
    ip: Option<String>,
    domain: Option<String>,
    #[serde(default)]
    hostname: Vec<String>,
}

pub async fn fetch(client: &Client, domain: &str, key: &str, max_pages: u32) -> Option<PassiveHit> {
    let mut hit = PassiveHit::default();
    let query = format!("ssl.cert.subject.cn=\"{domain}\" || hostname=\"{domain}\"");
    let encoded = base64::engine::general_purpose::STANDARD.encode(query.as_bytes());
    for page in 1..=max_pages {
        let body = json!({
            "qbase64": encoded,
            "page": page,
            "pagesize": 100,
            "fields": "ip,domain,hostname"
        });
        let response = client
            .raw()
            .post(ENDPOINT)
            .header("API-KEY", key)
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
            .and_then(|r| r.error_for_status());
        let parsed: ZoomResponse = match response {
            Ok(r) => match r.json().await {
                Ok(v) => v,
                Err(_) => break,
            },
            Err(_) => break,
        };
        if parsed.data.is_empty() {
            break;
        }
        for item in &parsed.data {
            let ip = item.ip.clone().filter(|v| util::is_valid_ip(v));
            let mut host = item
                .domain
                .as_ref()
                .map(|d| util::normalize_host(d))
                .filter(|d| util::in_scope(d, domain));
            if host.is_none() {
                host = item
                    .hostname
                    .iter()
                    .map(|h| util::normalize_host(h))
                    .find(|h| util::in_scope(h, domain));
            }
            hit.record(host, ip);
        }
    }
    Some(hit)
}
