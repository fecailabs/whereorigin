use crate::model::{HostResult, Origins};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

pub fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

#[derive(Debug, Clone)]
pub struct Risk {
    pub kind: String,
    pub subdomain: String,
    pub target: String,
    pub score: u32,
    pub severity: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Summary {
    pub risks: Vec<Risk>,
    pub counts: BTreeMap<String, u32>,
    pub overall: String,
}

fn is_private(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unique_local(),
        Err(_) => false,
    }
}

fn active_confidence(origins: &Origins) -> BTreeMap<String, f64> {
    let mut map: BTreeMap<String, f64> = BTreeMap::new();
    for key in ["asnsweep", "bodyfingerprint"] {
        if let Some(module) = origins.modules.get(key) {
            for candidate in &module.candidates {
                let entry = map.entry(candidate.ip.clone()).or_insert(0.0);
                if candidate.confidence > *entry {
                    *entry = candidate.confidence;
                }
            }
        }
    }
    map
}

fn score_origin(ip: &str, source: &str, confidence: f64) -> (u32, &'static str, Vec<String>) {
    if is_private(ip) {
        return (95, "critical", vec!["private-ip".into()]);
    }
    if confidence >= 0.7 {
        return (80, "high", vec!["active-fingerprint-match".into()]);
    }
    if source == "dns" || source == "external" {
        return (80, "high", vec!["direct-dns-resolution".into()]);
    }
    if source == "mx" || source == "txt" {
        return (55, "medium", vec![source.to_string()]);
    }
    if source == "external-db" {
        return (55, "medium", vec!["external-database".into()]);
    }
    if source.starts_with("header:") {
        return (55, "medium", vec!["http-header-leak".into()]);
    }
    (30, "low", vec!["origin-candidate".into()])
}

fn score_header_leak(header: &str, raw: &str) -> (u32, &'static str, Vec<String>) {
    let leaked = crate::util::extract_ips(raw).into_iter().next();
    if let Some(ip) = &leaked {
        if is_private(ip) {
            return (95, "critical", vec!["private-ip-in-header".into()]);
        }
    }
    match header {
        "x-forwarded-for" | "x-real-ip" | "cf-connecting-ip" | "true-client-ip" | "x-client-ip" => {
            (70, "high", vec!["sensitive-forwarding-header".into()])
        }
        "via" | "x-served-by" | "x-cache" | "x-backend-server" | "x-origin-server" => {
            (40, "medium", vec!["infrastructure-header-leak".into()])
        }
        _ => (20, "low", vec!["header-leak".into()]),
    }
}

fn score_cloud(status: u64) -> (u32, &'static str, Vec<String>) {
    match status {
        200 | 401 | 403 => (70, "high", vec!["publicly-responsive-bucket".into()]),
        0 => (0, "info", vec!["not-tested".into()]),
        _ => (20, "low", vec!["bucket-probe-response".into()]),
    }
}

pub fn summarize(_results: &[HostResult], origins: &Origins) -> Summary {
    let confidence = active_confidence(origins);
    let mut risks = Vec::new();
    let mut counts: BTreeMap<String, u32> = SEVERITIES.iter().map(|s| (s.to_string(), 0)).collect();

    for entry in &origins.origin_ips {
        let conf = confidence.get(&entry.ip).copied().unwrap_or(0.0);
        let (score, severity, reasons) = score_origin(&entry.ip, &entry.source, conf);
        *counts.get_mut(severity).unwrap() += 1;
        risks.push(Risk {
            kind: "origin-candidate".into(),
            subdomain: entry.subdomain.clone(),
            target: entry.ip.clone(),
            score,
            severity: severity.to_string(),
            reasons,
        });
    }

    for leak in &origins.header_leaks {
        let (score, severity, reasons) = score_header_leak(&leak.header, &leak.raw);
        *counts.get_mut(severity).unwrap() += 1;
        risks.push(Risk {
            kind: "header-leak".into(),
            subdomain: String::new(),
            target: format!("{}: {}", leak.header, leak.raw),
            score,
            severity: severity.to_string(),
            reasons,
        });
    }

    if let Some(module) = origins.modules.get("cloudstorage") {
        if let Some(found) = module.extra.get("found").and_then(|v| v.as_array()) {
            for entry in found {
                let status = entry.get("status").and_then(|s| s.as_u64()).unwrap_or(0);
                let url = entry.get("url").and_then(|u| u.as_str()).unwrap_or("");
                let (score, severity, reasons) = score_cloud(status);
                *counts.get_mut(severity).unwrap() += 1;
                risks.push(Risk {
                    kind: "cloudstorage".into(),
                    subdomain: String::new(),
                    target: url.to_string(),
                    score,
                    severity: severity.to_string(),
                    reasons,
                });
            }
        }
    }

    risks.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| b.score.cmp(&a.score))
    });

    let overall = SEVERITIES
        .iter()
        .rev()
        .find(|s| counts.get(**s).copied().unwrap_or(0) > 0)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "info".to_string());

    Summary {
        risks,
        counts,
        overall,
    }
}
