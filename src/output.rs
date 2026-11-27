use crate::model::{HostStatus, Origins, ScanReport};
use crate::providers;
use anyhow::Result;
use owo_colors::OwoColorize;
use std::io::Write;

pub fn write_json<W: Write>(writer: &mut W, report: &ScanReport) -> Result<()> {
    serde_json::to_writer_pretty(&mut *writer, report)?;
    writeln!(writer)?;
    Ok(())
}

pub fn write_csv<W: Write>(writer: &mut W, report: &ScanReport) -> Result<()> {
    writeln!(writer, "subdomain,ip,type,service")?;
    for host in &report.results {
        for ip in &host.ips {
            writeln!(writer, "{},{},real,", host.subdomain, ip)?;
        }
        for p in &host.protected {
            writeln!(
                writer,
                "{},{},protected,{}",
                host.subdomain, p.ip, p.service
            )?;
        }
    }
    if let Some(origins) = &report.origins {
        for entry in &origins.origin_ips {
            writeln!(
                writer,
                "{},{},origin,{}",
                entry.subdomain, entry.ip, entry.source
            )?;
        }
    }
    Ok(())
}

pub fn print_normal(report: &ScanReport, quiet: bool, verbose: bool, color: bool) {
    let mut real = Vec::new();
    let mut protected: Vec<(&str, &str, &str)> = Vec::new();
    for host in &report.results {
        if host.status != HostStatus::Found {
            continue;
        }
        for ip in &host.ips {
            real.push((host.subdomain.as_str(), ip.as_str()));
        }
        for p in &host.protected {
            protected.push((host.subdomain.as_str(), p.ip.as_str(), p.service.as_str()));
        }
    }

    if !real.is_empty() {
        print_header("Exposed IP addresses", color);
        for (sub, ip) in &real {
            if color {
                println!("  {}  {}", ip.bright_green().bold(), sub.dimmed());
            } else {
                println!("  {ip}  {sub}");
            }
        }
    } else if !quiet {
        println!("No directly exposed IP addresses from the wordlist scan.");
    }

    if !quiet && !protected.is_empty() {
        print_header("Protected hosts", color);
        for (sub, ip, service) in &protected {
            let label = providers::find(service).map(|p| p.label).unwrap_or(service);
            if color {
                println!("  {}  {}  {}", ip.yellow(), sub.dimmed(), label.cyan());
            } else {
                println!("  {ip}  {sub}  [{label}]");
            }
        }
    }

    if let Some(origins) = &report.origins {
        print_origins(origins, quiet, verbose, color);
    }
}

fn print_origins(origins: &Origins, quiet: bool, verbose: bool, color: bool) {
    if !origins.origin_ips.is_empty() {
        print_header("Origin candidates", color);
        for entry in &origins.origin_ips {
            let extra = match entry.confidence {
                Some(c) => format!(" (confidence {c:.2})"),
                None => String::new(),
            };
            if color {
                println!(
                    "  {}  {}  {}{}",
                    entry.ip.bright_red().bold(),
                    entry.subdomain.dimmed(),
                    entry.source.magenta(),
                    extra
                );
            } else {
                println!(
                    "  {}  {}  [{}]{}",
                    entry.ip, entry.subdomain, entry.source, extra
                );
            }
        }
    }

    if !origins.origin_ranges.is_empty() {
        print_header("Origin ranges", color);
        for entry in &origins.origin_ranges {
            println!("  {}  [{}]", entry.range, entry.source);
        }
    }

    if let Some(backend) = &origins.backend {
        println!("\nDetected backend: {backend}");
    }

    if verbose {
        if !origins.cname_chain.is_empty() {
            print_header("CNAME chain", color);
            println!("  {}", origins.cname_chain.join(" -> "));
        }
        if !origins.header_leaks.is_empty() {
            print_header("Header leaks", color);
            for leak in &origins.header_leaks {
                println!("  {}: {}", leak.header, leak.raw);
            }
        }
        if !origins.external_subdomains.is_empty() {
            print_header("Discovered subdomains", color);
            for sub in &origins.external_subdomains {
                println!("  {sub}");
            }
        }
    } else if !quiet {
        let count = origins.external_subdomains.len();
        if count > 0 {
            println!(
                "\n{count} subdomains discovered from passive sources (use --verbose to list)."
            );
        }
    }
}

fn print_header(title: &str, color: bool) {
    if color {
        println!("\n{}", title.bold().underline());
    } else {
        println!("\n{title}");
        println!("{}", "-".repeat(title.len()));
    }
}

pub fn list_services() {
    println!("Supported providers:");
    for def in providers::PROVIDERS {
        let live = if def.live.is_some() { " (live)" } else { "" };
        println!("  {:<14} {}{}", def.key, def.label, live);
    }
}
