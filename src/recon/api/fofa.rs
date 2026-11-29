use super::PassiveHit;
use crate::config::FofaKeys;
use crate::httpx::Client;
use crate::util;
use base64::Engine;
use serde::Deserialize;

const ENDPOINT: &str = "https://fofa.info/api/v1/search/all";
const PAGE_SIZE: u32 = 1000;

#[derive(Deserialize)]
struct FofaResponse {
    error: Option<bool>,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    results: Vec<Vec<String>>,
}

pub async fn fetch(client: &Client, domain: &str, keys: &FofaKeys, max: u64) -> Option<PassiveHit> {
    let email = keys.email.as_deref()?;
    let key = keys.key.as_deref()?;
    let query = format!("domain=\"{domain}\" || cert=\"{domain}\"");
    let qbase64 = base64::engine::general_purpose::STANDARD.encode(query.as_bytes());
    let mut hit = PassiveHit::default();
    let mut page = 1u32;
    let mut collected = 0u64;
    loop {
        let url = format!(
            "{ENDPOINT}?email={email}&key={key}&qbase64={qbase64}&fields=host,ip,domain&size={PAGE_SIZE}&page={page}"
        );
        let response: FofaResponse = match client.get_json(&url).await {
            Ok(v) => match serde_json::from_value(v) {
                Ok(r) => r,
                Err(_) => break,
            },
            Err(_) => break,
        };
        if response.error.unwrap_or(false) {
            break;
        }
        if response.results.is_empty() {
            break;
        }
        for row in &response.results {
            let host = row.first().map(|h| sanitize_host(h));
            let ip = row.get(1).filter(|v| util::is_valid_ip(v)).cloned();
            let host = host.filter(|h| util::in_scope(h, domain));
            hit.record(host, ip);
        }
        collected += response.results.len() as u64;
        if collected >= max
            || collected >= response.size
            || response.results.len() < PAGE_SIZE as usize
        {
            break;
        }
        page += 1;
    }
    Some(hit)
}

fn sanitize_host(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = trimmed.split('/').next().unwrap_or(trimmed);
    let host = host.split(':').next().unwrap_or(host);
    util::normalize_host(host)
}

pub async fn favicon(client: &Client, hash: i32, keys: &FofaKeys, max: u64) -> Option<PassiveHit> {
    let email = keys.email.as_deref()?;
    let key = keys.key.as_deref()?;
    let query = format!("icon_hash=\"{hash}\"");
    let qbase64 = base64::engine::general_purpose::STANDARD.encode(query.as_bytes());
    let mut hit = PassiveHit::default();
    let mut page = 1u32;
    let mut collected = 0u64;
    loop {
        let url = format!(
            "{ENDPOINT}?email={email}&key={key}&qbase64={qbase64}&fields=host,ip&size={PAGE_SIZE}&page={page}"
        );
        let response: FofaResponse = match client.get_json(&url).await {
            Ok(v) => match serde_json::from_value(v) {
                Ok(r) => r,
                Err(_) => break,
            },
            Err(_) => break,
        };
        if response.error.unwrap_or(false) || response.results.is_empty() {
            break;
        }
        for row in &response.results {
            let ip = row.get(1).filter(|v| util::is_valid_ip(v)).cloned();
            hit.record(None, ip);
        }
        collected += response.results.len() as u64;
        if collected >= max
            || collected >= response.size
            || response.results.len() < PAGE_SIZE as usize
        {
            break;
        }
        page += 1;
    }
    Some(hit)
}
