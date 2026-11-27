use super::PassiveHit;
use crate::httpx::Client;
use crate::util;
use serde::Deserialize;

const ENDPOINT: &str = "https://app.netlas.io/api/responses/";

#[derive(Deserialize)]
struct NetlasResponse {
    #[serde(default)]
    items: Vec<NetlasItem>,
}

#[derive(Deserialize)]
struct NetlasItem {
    data: Option<NetlasData>,
}

#[derive(Deserialize)]
struct NetlasData {
    ip: Option<String>,
    #[serde(default)]
    domain: Vec<String>,
}

pub async fn fetch(
    client: &Client,
    domain: &str,
    key: &str,
    max_results: u32,
) -> Option<PassiveHit> {
    let query = format!("certificate.subject.common_name:{domain} OR domain:*.{domain}");
    let mut hit = PassiveHit::default();
    let mut start = 0u32;
    let step = 20u32;
    while start < max_results {
        let url = format!(
            "{ENDPOINT}?q={}&start={start}&fields=ip,domain,http.title",
            urlencode(&query)
        );
        let response = match client
            .raw()
            .get(&url)
            .header("X-API-Key", key)
            .header("Accept", "application/json")
            .send()
            .await
            .and_then(|r| r.error_for_status())
        {
            Ok(r) => r,
            Err(_) => break,
        };
        let parsed: NetlasResponse = match response.json().await {
            Ok(p) => p,
            Err(_) => break,
        };
        if parsed.items.is_empty() {
            break;
        }
        for item in &parsed.items {
            if let Some(data) = &item.data {
                let ip = data.ip.clone().filter(|v| util::is_valid_ip(v));
                let host = data
                    .domain
                    .iter()
                    .map(|d| util::normalize_host(d))
                    .find(|d| util::in_scope(d, domain));
                hit.record(host, ip);
            }
        }
        if (parsed.items.len() as u32) < step {
            break;
        }
        start += step;
    }
    Some(hit)
}

fn urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}
