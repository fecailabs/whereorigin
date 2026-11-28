use crate::httpx::Client;
use crate::model::Pair;
use crate::util;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct CrtShEntry {
    name_value: Option<String>,
}

pub async fn crtsh(client: &Client, domain: &str) -> BTreeSet<String> {
    let mut subs = BTreeSet::new();
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    if let Ok(entries) = client
        .raw()
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
    {
        if let Ok(list) = entries.json::<Vec<CrtShEntry>>().await {
            for entry in list {
                if let Some(value) = entry.name_value {
                    for line in value.split('\n') {
                        let name = util::normalize_host(line);
                        if !name.starts_with('*') && util::in_scope(&name, domain) {
                            subs.insert(name);
                        }
                    }
                }
            }
        }
    }
    subs
}

#[derive(Deserialize)]
struct CertSpotterEntry {
    dns_names: Option<Vec<String>>,
}

pub async fn certspotter(client: &Client, domain: &str) -> BTreeSet<String> {
    let mut subs = BTreeSet::new();
    let url = format!(
        "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
    );
    if let Ok(list) = client.get_json(&url).await {
        if let Ok(entries) = serde_json::from_value::<Vec<CertSpotterEntry>>(list) {
            for entry in entries {
                for name in entry.dns_names.unwrap_or_default() {
                    let name = util::normalize_host(&name);
                    if !name.starts_with('*') && util::in_scope(&name, domain) {
                        subs.insert(name);
                    }
                }
            }
        }
    }
    subs
}

pub async fn hackertarget(client: &Client, domain: &str) -> BTreeSet<Pair> {
    let mut pairs = BTreeSet::new();
    let url = format!("https://api.hackertarget.com/hostsearch/?q={domain}");
    if let Ok(body) = client.get_text(&url).await {
        if body.contains("API count exceeded") || body.contains("error") {
            return pairs;
        }
        for line in body.lines() {
            let mut parts = line.splitn(2, ',');
            if let (Some(sub), Some(ip)) = (parts.next(), parts.next()) {
                let sub = util::normalize_host(sub);
                if util::in_scope(&sub, domain) && util::is_valid_ip(ip.trim()) {
                    pairs.insert(Pair {
                        subdomain: sub,
                        ip: ip.trim().to_string(),
                    });
                }
            }
        }
    }
    pairs
}

pub async fn rapiddns(client: &Client, domain: &str) -> BTreeSet<Pair> {
    let mut pairs = BTreeSet::new();
    let url = format!("https://rapiddns.io/subdomain/{domain}?full=1");
    if let Ok(body) = client.get_text(&url).await {
        let mut current_sub: Option<String> = None;
        for cell in body.split("<td").skip(1) {
            if let Some(start) = cell.find('>') {
                let rest = &cell[start + 1..];
                let end = rest.find("</td>").unwrap_or(rest.len());
                let text = strip_tags(&rest[..end]);
                let text = text.trim();
                if util::in_scope(text, domain) && !util::is_valid_ip(text) {
                    current_sub = Some(util::normalize_host(text));
                } else if util::is_valid_ip(text) {
                    if let Some(sub) = &current_sub {
                        pairs.insert(Pair {
                            subdomain: sub.clone(),
                            ip: text.to_string(),
                        });
                        current_sub = None;
                    }
                }
            }
        }
    }
    pairs
}

#[derive(Deserialize)]
struct OtxPassive {
    passive_dns: Option<Vec<OtxRecord>>,
}

#[derive(Deserialize)]
struct OtxRecord {
    hostname: Option<String>,
    address: Option<String>,
}

pub async fn anubis(client: &Client, domain: &str) -> BTreeSet<String> {
    let mut subs = BTreeSet::new();
    let url = format!("https://jldc.me/anubis/subdomains/{domain}");
    if let Ok(value) = client.get_json(&url).await {
        if let Ok(list) = serde_json::from_value::<Vec<String>>(value) {
            for name in list {
                let name = util::normalize_host(&name);
                if !name.starts_with('*') && util::in_scope(&name, domain) {
                    subs.insert(name);
                }
            }
        }
    }
    subs
}

#[derive(Deserialize)]
struct UrlscanResponse {
    #[serde(default)]
    results: Vec<UrlscanResult>,
}

#[derive(Deserialize)]
struct UrlscanResult {
    page: Option<UrlscanPage>,
}

#[derive(Deserialize)]
struct UrlscanPage {
    domain: Option<String>,
}

pub async fn urlscan(client: &Client, domain: &str) -> BTreeSet<String> {
    let mut subs = BTreeSet::new();
    let url = format!("https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000");
    if let Ok(value) = client.get_json(&url).await {
        if let Ok(resp) = serde_json::from_value::<UrlscanResponse>(value) {
            for result in resp.results {
                if let Some(page) = result.page {
                    if let Some(host) = page.domain {
                        let host = util::normalize_host(&host);
                        if util::in_scope(&host, domain) {
                            subs.insert(host);
                        }
                    }
                }
            }
        }
    }
    subs
}

pub async fn otx(client: &Client, domain: &str) -> BTreeSet<Pair> {
    let mut pairs = BTreeSet::new();
    let url = format!("https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns");
    if let Ok(value) = client.get_json(&url).await {
        if let Ok(data) = serde_json::from_value::<OtxPassive>(value) {
            for record in data.passive_dns.unwrap_or_default() {
                let host = record.hostname.map(|h| util::normalize_host(&h));
                let addr = record.address.unwrap_or_default();
                if let Some(host) = host {
                    if util::in_scope(&host, domain) && util::is_valid_ip(&addr) {
                        pairs.insert(Pair {
                            subdomain: host,
                            ip: addr,
                        });
                    }
                }
            }
        }
    }
    pairs
}

fn strip_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut inside = false;
    for ch in input.chars() {
        match ch {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(ch),
            _ => {}
        }
    }
    out
}
