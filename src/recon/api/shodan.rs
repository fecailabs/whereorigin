use super::PassiveHit;
use crate::httpx::Client;
use crate::util;
use serde::Deserialize;

const DNS_ENDPOINT: &str = "https://api.shodan.io/dns/domain";
const SEARCH_ENDPOINT: &str = "https://api.shodan.io/shodan/host/search";

#[derive(Deserialize)]
struct DnsResponse {
    #[serde(default)]
    data: Vec<DnsRecord>,
}

#[derive(Deserialize)]
struct DnsRecord {
    #[serde(default)]
    subdomain: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct SearchResponse {
    #[serde(default)]
    matches: Vec<SearchMatch>,
    #[serde(default)]
    total: u64,
}

#[derive(Deserialize)]
struct SearchMatch {
    ip_str: Option<String>,
    #[serde(default)]
    hostnames: Vec<String>,
}

pub async fn fetch(client: &Client, domain: &str, key: &str, max_pages: u32) -> Option<PassiveHit> {
    let mut hit = PassiveHit::default();
    let dns_url = format!("{DNS_ENDPOINT}/{domain}?key={key}");
    if let Ok(value) = client.get_json(&dns_url).await {
        if let Ok(dns) = serde_json::from_value::<DnsResponse>(value) {
            for record in dns.data {
                if record.kind != "A" && record.kind != "AAAA" {
                    continue;
                }
                let host = if record.subdomain.is_empty() {
                    domain.to_string()
                } else {
                    format!("{}.{}", record.subdomain, domain)
                };
                let ip = Some(record.value).filter(|v| util::is_valid_ip(v));
                hit.record(Some(util::normalize_host(&host)), ip);
            }
        }
    }
    let query = format!("ssl.cert.subject.cn:\"{domain}\" hostname:\"{domain}\"");
    let encoded = urlencode(&query);
    let mut page = 1u32;
    loop {
        let url = format!("{SEARCH_ENDPOINT}?key={key}&query={encoded}&page={page}");
        let response: SearchResponse = match client.get_json(&url).await {
            Ok(v) => match serde_json::from_value(v) {
                Ok(r) => r,
                Err(_) => break,
            },
            Err(_) => break,
        };
        if response.matches.is_empty() {
            break;
        }
        for m in &response.matches {
            let ip = m.ip_str.clone().filter(|v| util::is_valid_ip(v));
            let host = m
                .hostnames
                .iter()
                .map(|h| util::normalize_host(h))
                .find(|h| util::in_scope(h, domain));
            hit.record(host, ip);
        }
        if page as u64 * 100 >= response.total || page >= max_pages {
            break;
        }
        page += 1;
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

pub async fn favicon(client: &Client, hash: i32, key: &str, max_pages: u32) -> Option<PassiveHit> {
    let mut hit = PassiveHit::default();
    let query = format!("http.favicon.hash:{hash}");
    let encoded = urlencode(&query);
    let mut page = 1u32;
    loop {
        let url = format!("{SEARCH_ENDPOINT}?key={key}&query={encoded}&page={page}");
        let response: SearchResponse = match client.get_json(&url).await {
            Ok(v) => match serde_json::from_value(v) {
                Ok(r) => r,
                Err(_) => break,
            },
            Err(_) => break,
        };
        if response.matches.is_empty() {
            break;
        }
        for m in &response.matches {
            let ip = m.ip_str.clone().filter(|v| util::is_valid_ip(v));
            hit.record(None, ip);
        }
        if page as u64 * 100 >= response.total || page >= max_pages {
            break;
        }
        page += 1;
    }
    Some(hit)
}

pub async fn cert(
    client: &Client,
    fingerprint: &str,
    key: &str,
    max_pages: u32,
) -> Option<PassiveHit> {
    let mut hit = PassiveHit::default();
    let query = format!("ssl.cert.fingerprint:{fingerprint}");
    let encoded = urlencode(&query);
    let mut page = 1u32;
    loop {
        let url = format!("{SEARCH_ENDPOINT}?key={key}&query={encoded}&page={page}");
        let response: SearchResponse = match client.get_json(&url).await {
            Ok(v) => match serde_json::from_value(v) {
                Ok(r) => r,
                Err(_) => break,
            },
            Err(_) => break,
        };
        if response.matches.is_empty() {
            break;
        }
        for m in &response.matches {
            let ip = m.ip_str.clone().filter(|v| util::is_valid_ip(v));
            hit.record(None, ip);
        }
        if page as u64 * 100 >= response.total || page >= max_pages {
            break;
        }
        page += 1;
    }
    Some(hit)
}
