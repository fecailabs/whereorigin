use super::ModuleContext;
use super::fingerprint;
use crate::model::ModuleResult;
use crate::util;
use futures::stream::{FuturesUnordered, StreamExt};
use std::net::IpAddr;

pub async fn run(ctx: &ModuleContext) -> ModuleResult {
    let mut result = ModuleResult::default();
    let reference = fingerprint::reference(&ctx.active_client, &ctx.domain).await;
    let valid: Vec<String> = ctx
        .seed_ips
        .iter()
        .filter(|ip| ip.parse::<IpAddr>().map(util::is_public).unwrap_or(false))
        .cloned()
        .collect();
    if valid.is_empty() {
        return result;
    }
    let timeout = ctx.active_client.timeout();
    let mut candidates = Vec::new();
    let mut tasks = FuturesUnordered::new();
    for ip in valid {
        let client = ctx.active_client.clone();
        let domain = ctx.domain.clone();
        tasks.push(async move {
            let probe = fingerprint::probe(&client, &ip, &domain, timeout).await;
            (ip, probe)
        });
        if tasks.len() >= ctx.concurrency {
            if let Some((ip, probe)) = tasks.next().await {
                collect(ip, probe, &reference, &mut candidates);
            }
        }
    }
    while let Some((ip, probe)) = tasks.next().await {
        collect(ip, probe, &reference, &mut candidates);
    }
    candidates.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    result.candidates = candidates;
    result
}

fn collect(
    ip: String,
    probe: Option<fingerprint::Probe>,
    reference: &fingerprint::Reference,
    out: &mut Vec<crate::model::Candidate>,
) {
    if let Some(probe) = probe {
        let (score, reasons) = fingerprint::compare(&probe, reference);
        if score > 0.0 && !reasons.is_empty() {
            out.push(fingerprint::to_candidate(&ip, &probe, score, reasons));
        }
    }
}
