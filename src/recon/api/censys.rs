use super::PassiveHit;
use crate::config::CensysKeys;
use crate::httpx::Client;
use crate::util;
use base64::Engine;
use serde::Deserialize;

const ENDPOINT: &str = "https://search.censys.io/api/v2/hosts/search";

#[derive(Deserialize)]
struct CensysResponse {
    result: Option<CensysResult>,
}

#[derive(Deserialize)]
struct CensysResult {
    #[serde(default)]
    hits: Vec<CensysHit>,
    links: Option<CensysLinks>,
}

#[derive(Deserialize)]
struct CensysLinks {
    next: Option<String>,
}

#[derive(Deserialize)]
struct CensysHit {
    ip: Option<String>,
    #[serde(default)]
    names: Vec<String>,
}

pub async fn fetch(
    client: &Client,
    domain: &str,
    keys: &CensysKeys,
    max_pages: u32,
) -> Option<PassiveHit> {
    let id = keys.id.as_deref()?;
    let secret = keys.secret.as_deref()?;
    let auth = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
    let query =
        format!("services.tls.certificates.leaf_data.names: {domain} or dns.names: {domain}");
    let mut hit = PassiveHit::default();
    let mut cursor: Option<String> = None;
    for _ in 0..max_pages {
        let mut url = format!("{ENDPOINT}?q={}&per_page=100", urlencode(&query));
        if let Some(c) = &cursor {
            url.push_str(&format!("&cursor={}", urlencode(c)));
        }
        let response = match client
            .raw()
            .get(&url)
            .header("Authorization", format!("Basic {auth}"))
            .header("Accept", "application/json")
            .send()
            .await
            .and_then(|r| r.error_for_status())
        {
            Ok(r) => r,
            Err(_) => break,
        };
        let parsed: CensysResponse = match response.json().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let result = match parsed.result {
            Some(r) => r,
            None => break,
        };
        if result.hits.is_empty() {
            break;
        }
        for h in &result.hits {
            let ip = h.ip.clone().filter(|v| util::is_valid_ip(v));
            let host = h
                .names
                .iter()
                .map(|n| util::normalize_host(n))
                .find(|n| util::in_scope(n, domain));
            hit.record(host, ip);
        }
        cursor = result.links.and_then(|l| l.next).filter(|s| !s.is_empty());
        if cursor.is_none() {
            break;
        }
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
