mod banner;
mod cli;
mod config;
mod dnsx;
mod httpx;
mod model;
mod netmap;
mod origin;
mod output;
mod providers;
mod recon;
mod report;
mod risk;
mod scan;
mod util;
mod wordlist;

use anyhow::{Context, Result};
use clap::Parser;
use cli::{Cli, Format};
use config::Keys;
use model::{OriginIp, ScanReport};
use std::collections::BTreeSet;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let cli = Cli::parse();

    let banner_color = !cli.no_color && std::env::var_os("NO_COLOR").is_none();
    if !cli.quiet {
        eprintln!("{}", banner::render(banner_color));
    }

    if cli.list_services {
        output::list_services();
        return Ok(());
    }

    let domain = match &cli.domain {
        Some(d) => util::normalize_host(d.trim_start_matches("*.")),
        None => {
            eprintln!("error: a target domain is required");
            std::process::exit(2);
        }
    };

    let color = !cli.no_color && std::env::var_os("NO_COLOR").is_none();
    let timeout = Duration::from_secs(cli.timeout);
    let active_timeout = Duration::from_secs(cli.active_timeout);
    let client = httpx::Client::new(timeout)?;
    let active_client = httpx::Client::new(active_timeout)?;

    let resolver = if cli.resolvers.is_empty() {
        dnsx::Resolver::system(timeout)
    } else {
        dnsx::Resolver::with_nameservers(&cli.resolvers, timeout)
    };

    let selected = if cli.service.is_empty() {
        providers::all_keys()
    } else {
        for key in &cli.service {
            if providers::find(key).is_none() {
                eprintln!("error: unknown provider '{key}' (see --list-services)");
                std::process::exit(2);
            }
        }
        cli.service.clone()
    };

    if !cli.quiet && cli.format == Format::Normal {
        eprintln!(
            "[*] Building provider network map ({} providers)...",
            selected.len()
        );
    }
    let netmap = Arc::new(netmap::NetworkMap::build(&selected, &client).await);
    if !cli.quiet && cli.format == Format::Normal {
        eprintln!("[*] Mapped {} network ranges.", netmap.len());
    }

    let words = wordlist::load(&cli.wordlist).context("failed to load wordlist")?;
    if words.is_empty() {
        eprintln!("error: wordlist is empty");
        std::process::exit(1);
    }
    let subdomains: Vec<String> = words.iter().map(|w| format!("{w}.{domain}")).collect();

    let options = scan::ScanOptions {
        concurrency: cli.concurrency,
        rate: cli.rate,
        show_progress: !cli.quiet && cli.format == Format::Normal,
    };
    let results = scan::run(subdomains, resolver.clone(), netmap.clone(), options).await;

    let keys = Keys::load(cli.keyfile.as_deref()).unwrap_or_default();

    let mut origins = None;
    if cli.origin || cli.active {
        if !cli.quiet && cli.format == Format::Normal {
            eprintln!("[*] Running passive origin detection...");
        }
        let origin_config = origin::OriginConfig {
            use_api: !cli.no_api,
            crimeflare: cli
                .crimeflare
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
        };
        let mut found =
            origin::find_origins(&domain, &netmap, &client, &resolver, &keys, &origin_config).await;

        if cli.active {
            if !cli.quiet && cli.format == Format::Normal {
                eprintln!("[*] Running active origin reconnaissance...");
            }
            run_active(
                &cli,
                &domain,
                &netmap,
                &client,
                &active_client,
                &keys,
                &mut found,
            )
            .await;
        }
        origins = Some(found);
    }

    let report = ScanReport { results, origins };

    if let Some(format) = cli.report {
        let rendered = report::generate(&report, format);
        match &cli.report_output {
            Some(path) => {
                std::fs::write(path, &rendered)
                    .with_context(|| format!("failed to write report to {}", path.display()))?;
                if !cli.quiet {
                    eprintln!("[*] Report written to {}", path.display());
                }
            }
            None => println!("{rendered}"),
        }
    }

    emit(&cli, &report, color)?;
    Ok(())
}

async fn run_active(
    cli: &Cli,
    domain: &str,
    netmap: &Arc<netmap::NetworkMap>,
    client: &httpx::Client,
    active_client: &httpx::Client,
    keys: &Keys,
    origins: &mut model::Origins,
) {
    let modules: Vec<String> = if cli.module.is_empty() {
        vec!["asn".into(), "cloud".into(), "body".into()]
    } else {
        cli.module.iter().map(|m| m.key().to_string()).collect()
    };
    let seed_ips: Vec<String> = origins.origin_ips.iter().map(|o| o.ip.clone()).collect();

    let ctx = recon::ModuleContext {
        domain: domain.to_string(),
        netmap: netmap.clone(),
        client: client.clone(),
        active_client: active_client.clone(),
        keys: keys.clone(),
        seed_ips,
        sample: cli.sample,
        max_ips: 256,
        max_prefixes: 50,
        concurrency: cli.active_concurrency,
    };

    let mut existing: BTreeSet<String> = origins.origin_ips.iter().map(|o| o.ip.clone()).collect();
    for name in modules {
        if let Some((key, result)) = recon::run(&name, &ctx).await {
            for candidate in &result.candidates {
                if existing.insert(candidate.ip.clone()) {
                    origins.origin_ips.push(OriginIp {
                        subdomain: domain.to_string(),
                        ip: candidate.ip.clone(),
                        source: key.clone(),
                        provider: None,
                        confidence: Some(candidate.confidence),
                        reasons: candidate.reasons.clone(),
                    });
                }
            }
            if let Some(pairs) = result.extra.get("pairs").and_then(|v| v.as_array()) {
                for pair in pairs {
                    if let Some(ip) = pair.get("ip").and_then(|v| v.as_str()) {
                        if util::is_valid_ip(ip)
                            && netmap.classify(ip).is_none()
                            && existing.insert(ip.to_string())
                        {
                            let sub = pair
                                .get("subdomain")
                                .and_then(|v| v.as_str())
                                .unwrap_or(domain);
                            origins.origin_ips.push(OriginIp {
                                subdomain: sub.to_string(),
                                ip: ip.to_string(),
                                source: key.clone(),
                                provider: None,
                                confidence: None,
                                reasons: Vec::new(),
                            });
                        }
                    }
                }
            }
            origins.modules.insert(key, result);
        }
    }
}

fn emit(cli: &Cli, report: &ScanReport, color: bool) -> Result<()> {
    match cli.format {
        Format::Normal => {
            output::print_normal(report, cli.quiet, cli.verbose, color);
        }
        Format::Json => match &cli.output {
            Some(path) => {
                let mut file = std::fs::File::create(path)?;
                output::write_json(&mut file, report)?;
            }
            None => {
                let stdout = std::io::stdout();
                let mut lock = stdout.lock();
                output::write_json(&mut lock, report)?;
            }
        },
        Format::Csv => match &cli.output {
            Some(path) => {
                let mut file = std::fs::File::create(path)?;
                output::write_csv(&mut file, report)?;
            }
            None => {
                let stdout = std::io::stdout();
                let mut lock = stdout.lock();
                output::write_csv(&mut lock, report)?;
            }
        },
    }
    let _ = std::io::stdout().flush();
    Ok(())
}
