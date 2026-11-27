use super::PassiveHit;
use crate::httpx::Client;
use crate::util;
use serde::Deserialize;

const BASE: &str = "https://www.virustotal.com/api/v3";

#[derive(Deserialize)]
struct ResolutionsResponse {
    #[serde(default)]
    data: Vec<ResolutionItem>,
    meta: Option<Meta>,
}

#[derive(Deserialize)]
struct ResolutionItem {
    attributes: Option<ResolutionAttrs>,
}

#[derive(Deserialize)]
struct ResolutionAttrs {
    ip_address: Option<String>,
    host_name: Option<String>,
}

#[derive(Deserialize)]
struct SubdomainsResponse {
    #[serde(default)]
    data: Vec<SubdomainItem>,
    meta: Option<Meta>,
}

#[derive(Deserialize)]
struct SubdomainItem {
    id: Option<String>,
}

#[derive(Deserialize)]
struct Meta {
    cursor: Option<String>,
}

pub async fn fetch(client: &Client, domain: &str, key: &str) -> Option<PassiveHit> {
    let mut hit = PassiveHit::default();

    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let mut url = format!("{BASE}/domains/{domain}/resolutions?limit=40");
        if let Some(c) = &cursor {
            url.push_str(&format!("&cursor={c}"));
        }
        let response = client
            .raw()
            .get(&url)
            .header("x-apikey", key)
            .send()
            .await
            .and_then(|r| r.error_for_status());
        let parsed: ResolutionsResponse = match response {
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
            if let Some(attrs) = &item.attributes {
                let ip = attrs.ip_address.clone().filter(|v| util::is_valid_ip(v));
                let host = attrs
                    .host_name
                    .as_ref()
                    .map(|h| util::normalize_host(h))
                    .filter(|h| util::in_scope(h, domain));
                hit.record(host, ip);
            }
        }
        cursor = parsed.meta.and_then(|m| m.cursor).filter(|c| !c.is_empty());
        if cursor.is_none() {
            break;
        }
    }

    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let mut url = format!("{BASE}/domains/{domain}/subdomains?limit=40");
        if let Some(c) = &cursor {
            url.push_str(&format!("&cursor={c}"));
        }
        let response = client
            .raw()
            .get(&url)
            .header("x-apikey", key)
            .send()
            .await
            .and_then(|r| r.error_for_status());
        let parsed: SubdomainsResponse = match response {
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
            if let Some(id) = &item.id {
                let host = util::normalize_host(id);
                if util::in_scope(&host, domain) {
                    hit.subdomains.insert(host);
                }
            }
        }
        cursor = parsed.meta.and_then(|m| m.cursor).filter(|c| !c.is_empty());
        if cursor.is_none() {
            break;
        }
    }

    Some(hit)
}
