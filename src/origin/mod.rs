pub mod headers;
pub mod passive;

use crate::config::Keys;
use crate::dnsx::Resolver;
use crate::httpx::Client;
use crate::model::{OriginIp, OriginRange, Origins, Pair, PtrHint};
use crate::netmap::NetworkMap;
use crate::recon::api;
use crate::util;
use std::collections::BTreeSet;

pub struct OriginConfig {
    pub use_api: bool,
    pub crimeflare: Option<String>,
}

pub async fn find_origins(
    domain: &str,
    netmap: &NetworkMap,
    client: &Client,
    resolver: &Resolver,
    keys: &Keys,
    config: &OriginConfig,
) -> Origins {
    let mut origins = Origins {
        domain: domain.to_string(),
        ..Default::default()
    };

    let (
        chain,
        crtsh,
        certspotter,
        hackertarget,
        rapiddns,
        otx,
        anubis,
        urlscan,
        header_info,
        favicon,
    ) = tokio::join!(
        headers::cname_chain(resolver, domain),
        passive::crtsh(client, domain),
        passive::certspotter(client, domain),
        passive::hackertarget(client, domain),
        passive::rapiddns(client, domain),
        passive::otx(client, domain),
        passive::anubis(client, domain),
        passive::urlscan(client, domain),
        headers::inspect_headers(client, domain),
        headers::favicon(client, domain),
    );

    origins.backend = headers::detect_backend(&chain);
    origins.cname_chain = chain;
    origins.ct_subdomains = crtsh.iter().cloned().collect();
    origins.certspotter_subdomains = certspotter.iter().cloned().collect();
    origins.hackertarget_pairs = hackertarget.iter().cloned().collect();
    origins.rapiddns_pairs = rapiddns.iter().cloned().collect();
    origins.otx_pairs = otx.iter().cloned().collect();
    origins.header_leaks = header_info.leaks;
    origins.favicon_hash = favicon;
    origins.txt_records = resolver.lookup_txt(domain).await;
    origins.mx_hosts = resolver.lookup_mx(domain).await;

    let mut external: BTreeSet<String> = BTreeSet::new();
    external.extend(crtsh);
    external.extend(certspotter);
    external.extend(anubis);
    external.extend(urlscan);
    for pair in hackertarget.iter().chain(rapiddns.iter()).chain(otx.iter()) {
        external.insert(pair.subdomain.clone());
    }

    let mut known_ips: BTreeSet<String> = BTreeSet::new();
    for pair in hackertarget.iter().chain(rapiddns.iter()).chain(otx.iter()) {
        if util::is_valid_ip(&pair.ip) {
            known_ips.insert(pair.ip.clone());
        }
    }

    origins.cert_fingerprint = crate::recon::fingerprint::cert_fingerprint(domain).await;

    if config.use_api {
        run_api(
            domain,
            keys,
            client,
            &mut origins,
            &mut external,
            &mut known_ips,
        )
        .await;
    }

    if let Some(path) = &config.crimeflare {
        let hits = crimeflare_lookup(path, domain);
        for ip in &hits {
            known_ips.insert(ip.clone());
        }
        origins.crimeflare_ips = hits;
    }

    origins.external_subdomains = external.iter().cloned().collect();

    let mut candidates: BTreeSet<String> = external.clone();
    candidates.insert(domain.to_string());
    if let Some(last) = origins.cname_chain.last() {
        candidates.insert(last.clone());
    }
    for mx in &origins.mx_hosts {
        candidates.insert(util::normalize_host(mx));
    }

    let mut resolved: BTreeSet<String> = BTreeSet::new();
    let mut seen_origin: BTreeSet<String> = BTreeSet::new();
    for sub in &candidates {
        for addr in resolver.lookup_all(sub).await {
            if !util::is_meaningful_leak(&addr.to_string()) {
                continue;
            }
            let ip = addr.to_string();
            if !resolved.insert(ip.clone()) {
                continue;
            }
            let provider = netmap.classify_addr(addr).map(|p| p.to_string());
            if provider.is_none() && seen_origin.insert(ip.clone()) {
                let source = if external.contains(sub) {
                    "external"
                } else if origins
                    .mx_hosts
                    .iter()
                    .any(|m| &util::normalize_host(m) == sub)
                {
                    "mx"
                } else {
                    "dns"
                };
                origins.origin_ips.push(OriginIp {
                    subdomain: sub.clone(),
                    ip: ip.clone(),
                    source: source.to_string(),
                    provider: None,
                    confidence: None,
                    reasons: Vec::new(),
                });
            }
            if let Some(ptr) = resolver.reverse(addr).await {
                origins.ptr_hints.push(PtrHint { ip, ptr });
            }
        }
    }

    for ip in &known_ips {
        if seen_origin.contains(ip) {
            continue;
        }
        if util::is_meaningful_leak(ip) && netmap.classify(ip).is_none() {
            seen_origin.insert(ip.clone());
            origins.origin_ips.push(OriginIp {
                subdomain: domain.to_string(),
                ip: ip.clone(),
                source: "external-db".to_string(),
                provider: None,
                confidence: None,
                reasons: Vec::new(),
            });
        }
    }

    for txt in &origins.txt_records {
        for ip in util::extract_host_ips(txt) {
            if seen_origin.contains(&ip) || !util::is_meaningful_leak(&ip) {
                continue;
            }
            if netmap.classify(&ip).is_none() {
                seen_origin.insert(ip.clone());
                origins.origin_ips.push(OriginIp {
                    subdomain: domain.to_string(),
                    ip,
                    source: "txt".to_string(),
                    provider: None,
                    confidence: None,
                    reasons: Vec::new(),
                });
            }
        }
        for cidr in util::extract_cidrs(txt) {
            if origins.origin_ranges.iter().any(|r| r.range == cidr) {
                continue;
            }
            if let Ok(net) = cidr.parse::<ipnet::IpNet>() {
                if !netmap.is_provider_net(&net) {
                    origins.origin_ranges.push(OriginRange {
                        range: cidr,
                        source: "txt".to_string(),
                    });
                }
            }
        }
    }

    for leak in &origins.header_leaks {
        if let Some(ip) = &leak.ip {
            if seen_origin.contains(ip) || !util::is_meaningful_leak(ip) {
                continue;
            }
            if netmap.classify(ip).is_none() {
                seen_origin.insert(ip.clone());
                origins.origin_ips.push(OriginIp {
                    subdomain: domain.to_string(),
                    ip: ip.clone(),
                    source: format!("header:{}", leak.header),
                    provider: None,
                    confidence: None,
                    reasons: Vec::new(),
                });
            }
        }
    }

    origins
}

fn crimeflare_lookup(path: &str, domain: &str) -> Vec<String> {
    let data = match std::fs::read_to_string(path) {
        Ok(data) => data,
        Err(_) => return Vec::new(),
    };
    let suffix = format!(".{domain}");
    let mut found: BTreeSet<String> = BTreeSet::new();
    for line in data.lines() {
        let mut fields = line.split_whitespace();
        let host = match (fields.next(), fields.next()) {
            (Some(_zone), Some(host)) => host,
            _ => continue,
        };
        let host = util::normalize_host(host);
        if host != domain && !host.ends_with(&suffix) {
            continue;
        }
        if let Some(ip) = fields.next() {
            if util::is_valid_ip(ip) {
                found.insert(ip.to_string());
            }
        }
    }
    found.into_iter().collect()
}

async fn run_api(
    domain: &str,
    keys: &Keys,
    client: &Client,
    origins: &mut Origins,
    external: &mut BTreeSet<String>,
    known_ips: &mut BTreeSet<String>,
) {
    let fofa = api::fofa::fetch(client, domain, &keys.fofa, 1000);
    let shodan = async {
        match keys.shodan.key.as_deref() {
            Some(k) => api::shodan::fetch(client, domain, k, 5).await,
            None => None,
        }
    };
    let censys = api::censys::fetch(client, domain, &keys.censys, 5);
    let netlas = async {
        match keys.netlas.key.as_deref() {
            Some(k) => api::netlas::fetch(client, domain, k, 200).await,
            None => None,
        }
    };
    let criminalip = async {
        match keys.criminalip.key.as_deref() {
            Some(k) => api::criminalip::fetch(client, domain, k, 10).await,
            None => None,
        }
    };
    let zoomeye = async {
        match keys.zoomeye.key.as_deref() {
            Some(k) => api::zoomeye::fetch(client, domain, k, 5).await,
            None => None,
        }
    };
    let securitytrails = async {
        match keys.securitytrails.key.as_deref() {
            Some(k) => api::securitytrails::fetch(client, domain, k).await,
            None => None,
        }
    };
    let virustotal = async {
        match keys.virustotal.key.as_deref() {
            Some(k) => api::virustotal::fetch(client, domain, k).await,
            None => None,
        }
    };

    let (fofa, shodan, censys, netlas, criminalip, zoomeye, securitytrails, virustotal) = tokio::join!(
        fofa,
        shodan,
        censys,
        netlas,
        criminalip,
        zoomeye,
        securitytrails,
        virustotal
    );

    apply(fofa, &mut origins.fofa_pairs, external, known_ips);
    apply(shodan, &mut origins.shodan_pairs, external, known_ips);
    apply(censys, &mut origins.censys_pairs, external, known_ips);
    apply(netlas, &mut origins.netlas_pairs, external, known_ips);
    apply(
        criminalip,
        &mut origins.criminalip_pairs,
        external,
        known_ips,
    );
    apply(zoomeye, &mut origins.zoomeye_pairs, external, known_ips);
    apply(
        securitytrails,
        &mut origins.securitytrails_pairs,
        external,
        known_ips,
    );
    apply(
        virustotal,
        &mut origins.virustotal_pairs,
        external,
        known_ips,
    );

    if let Some(hash) = origins.favicon_hash.shodan {
        let shodan_favicon = async {
            match keys.shodan.key.as_deref() {
                Some(k) => api::shodan::favicon(client, hash, k, 5).await,
                None => None,
            }
        };
        let fofa_favicon = api::fofa::favicon(client, hash, &keys.fofa, 1000);
        let (shodan_favicon, fofa_favicon) = tokio::join!(shodan_favicon, fofa_favicon);
        let mut discovered: BTreeSet<String> = BTreeSet::new();
        for hit in [shodan_favicon, fofa_favicon].into_iter().flatten() {
            discovered.extend(hit.ips);
        }
        for ip in &discovered {
            known_ips.insert(ip.clone());
        }
        origins.favicon_ips = discovered.into_iter().collect();
    }

    if let Some(fingerprint) = origins.cert_fingerprint.clone() {
        if let Some(key) = keys.shodan.key.as_deref() {
            if let Some(hit) = api::shodan::cert(client, &fingerprint, key, 5).await {
                let mut discovered: BTreeSet<String> = BTreeSet::new();
                discovered.extend(hit.ips);
                for ip in &discovered {
                    known_ips.insert(ip.clone());
                }
                origins.cert_ips = discovered.into_iter().collect();
            }
        }
    }
}

fn apply(
    hit: Option<api::PassiveHit>,
    target: &mut Vec<Pair>,
    external: &mut BTreeSet<String>,
    known_ips: &mut BTreeSet<String>,
) {
    if let Some(hit) = hit {
        *target = hit.pairs.iter().cloned().collect();
        external.extend(hit.subdomains);
        known_ips.extend(hit.ips.into_iter().filter(|ip| util::is_valid_ip(ip)));
    }
}

#[cfg(test)]
mod tests {
    use super::crimeflare_lookup;
    use std::io::Write;

    #[test]
    fn crimeflare_extracts_domain_ips() {
        let mut file = tempfile();
        writeln!(file.0, "000001 example.com 1.2.3.4").unwrap();
        writeln!(file.0, "000002 www.example.com 5.6.7.8").unwrap();
        writeln!(file.0, "000003 other.org 9.9.9.9").unwrap();
        file.0.flush().unwrap();
        let ips = crimeflare_lookup(&file.1, "example.com");
        assert!(ips.contains(&"1.2.3.4".to_string()));
        assert!(ips.contains(&"5.6.7.8".to_string()));
        assert!(!ips.contains(&"9.9.9.9".to_string()));
    }

    fn tempfile() -> (std::fs::File, String) {
        let path = std::env::temp_dir().join(format!("crimeflare-test-{}.txt", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        (file, path.to_string_lossy().into_owned())
    }
}
