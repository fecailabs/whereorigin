use super::ModuleContext;
use super::fingerprint;
use crate::httpx::Client;
use crate::model::ModuleResult;
use crate::util;
use futures::stream::{FuturesUnordered, StreamExt};
use ipnet::{IpNet, Ipv4Net};
use serde_json::json;
use std::collections::BTreeSet;
use std::net::IpAddr;

async fn asn_for_ip(client: &Client, ip: &str) -> Option<String> {
    let url = format!("https://stat.ripe.net/data/routing-status/data.json?resource={ip}");
    let value = client.get_json(&url).await.ok()?;
    let origin = value
        .get("data")?
        .get("last_seen")?
        .get("origin")?
        .as_str()
        .map(|s| s.to_string());
    origin.filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
}

async fn prefixes_for_asn(client: &Client, asn: &str) -> Vec<Ipv4Net> {
    let number = asn.to_ascii_uppercase().replace("AS", "");
    let url =
        format!("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{number}");
    let mut prefixes = Vec::new();
    if let Ok(value) = client.get_json(&url).await {
        if let Some(list) = value
            .get("data")
            .and_then(|d| d.get("prefixes"))
            .and_then(|p| p.as_array())
        {
            for item in list {
                if let Some(prefix) = item.get("prefix").and_then(|p| p.as_str()) {
                    if let Ok(net) = prefix.parse::<Ipv4Net>() {
                        prefixes.push(net);
                    }
                }
            }
        }
    }
    prefixes
}

fn generate_ips(prefixes: &[Ipv4Net], sample: bool, max: usize) -> Vec<String> {
    let mut ips = Vec::new();
    for net in prefixes {
        let hosts: Vec<_> = net.hosts().collect();
        if hosts.is_empty() {
            continue;
        }
        if sample {
            ips.push(hosts[hosts.len() / 2].to_string());
        } else {
            for host in hosts {
                ips.push(host.to_string());
                if ips.len() >= max {
                    return ips;
                }
            }
        }
        if ips.len() >= max {
            break;
        }
    }
    ips
}

pub async fn run(ctx: &ModuleContext) -> ModuleResult {
    let mut result = ModuleResult::default();
    let reference = fingerprint::reference(&ctx.active_client, &ctx.domain).await;

    let seeds: Vec<String> = ctx
        .seed_ips
        .iter()
        .filter(|ip| {
            ip.parse::<IpAddr>()
                .map(|a| util::is_public(a) && ctx.netmap.classify_addr(a).is_none())
                .unwrap_or(false)
        })
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect();

    let mut asns = BTreeSet::new();
    let mut asn_tasks = FuturesUnordered::new();
    for ip in &seeds {
        let client = ctx.client.clone();
        let ip = ip.clone();
        asn_tasks.push(async move { asn_for_ip(&client, &ip).await });
    }
    while let Some(asn) = asn_tasks.next().await {
        if let Some(asn) = asn {
            asns.insert(asn);
        }
    }

    let mut prefixes: Vec<Ipv4Net> = Vec::new();
    let mut prefix_tasks = FuturesUnordered::new();
    for asn in &asns {
        let client = ctx.client.clone();
        let asn = asn.clone();
        prefix_tasks.push(async move { prefixes_for_asn(&client, &asn).await });
    }
    while let Some(found) = prefix_tasks.next().await {
        for net in found {
            if !ctx.netmap.is_provider_net(&IpNet::V4(net)) && !prefixes.contains(&net) {
                prefixes.push(net);
            }
        }
    }
    prefixes.sort_by(|a, b| {
        b.prefix_len()
            .cmp(&a.prefix_len())
            .then_with(|| a.to_string().cmp(&b.to_string()))
    });
    prefixes.truncate(ctx.max_prefixes);

    result.extra.insert(
        "asns".to_string(),
        json!(asns.iter().cloned().collect::<Vec<_>>()),
    );
    result.extra.insert(
        "prefixes".to_string(),
        json!(prefixes.iter().map(|p| p.to_string()).collect::<Vec<_>>()),
    );

    if prefixes.is_empty() {
        return result;
    }

    let ips = generate_ips(&prefixes, ctx.sample, ctx.max_ips);
    let timeout = ctx.active_client.timeout();
    let mut candidates = Vec::new();
    let mut tasks = FuturesUnordered::new();
    for ip in ips {
        let client = ctx.active_client.clone();
        let domain = ctx.domain.clone();
        tasks.push(async move {
            let probe = fingerprint::probe(&client, &ip, &domain, timeout).await;
            (ip, probe)
        });
        if tasks.len() >= ctx.concurrency {
            if let Some((ip, Some(probe))) = tasks.next().await {
                let (score, reasons) = fingerprint::compare(&probe, &reference);
                if score > 0.0 && !reasons.is_empty() {
                    candidates.push(fingerprint::to_candidate(&ip, &probe, score, reasons));
                }
            }
        }
    }
    while let Some((ip, probe)) = tasks.next().await {
        if let Some(probe) = probe {
            let (score, reasons) = fingerprint::compare(&probe, &reference);
            if score > 0.0 && !reasons.is_empty() {
                candidates.push(fingerprint::to_candidate(&ip, &probe, score, reasons));
            }
        }
    }
    candidates.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    result.candidates = candidates;
    result
}
