use crate::dnsx::Resolver;
use crate::model::{HostResult, HostStatus, ProtectedIp};
use crate::netmap::NetworkMap;
use futures::stream::{FuturesUnordered, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

pub struct ScanOptions {
    pub concurrency: usize,
    pub rate: f64,
    pub show_progress: bool,
}

pub async fn resolve_host(subdomain: &str, resolver: &Resolver, netmap: &NetworkMap) -> HostResult {
    let mut result = HostResult {
        subdomain: subdomain.to_string(),
        ips: Vec::new(),
        protected: Vec::new(),
        status: HostStatus::NotFound,
    };
    let addrs = resolver.lookup_all(subdomain).await;
    if addrs.is_empty() {
        return result;
    }
    result.status = HostStatus::Found;
    for addr in addrs {
        match netmap.classify_addr(addr) {
            Some(provider) => result.protected.push(ProtectedIp {
                ip: addr.to_string(),
                service: provider.to_string(),
            }),
            None => result.ips.push(addr.to_string()),
        }
    }
    result
}

pub async fn run(
    subdomains: Vec<String>,
    resolver: Resolver,
    netmap: Arc<NetworkMap>,
    options: ScanOptions,
) -> Vec<HostResult> {
    let total = subdomains.len() as u64;
    let semaphore = Arc::new(Semaphore::new(options.concurrency.max(1)));
    let delay = if options.rate > 0.0 {
        Some(Duration::from_secs_f64(1.0 / options.rate))
    } else {
        None
    };
    let progress = if options.show_progress {
        let bar = ProgressBar::new(total);
        bar.set_style(
            ProgressStyle::with_template(
                "{spinner:.cyan} [{elapsed_precise}] [{bar:30.cyan/blue}] {pos}/{len} {msg}",
            )
            .unwrap()
            .progress_chars("=>-"),
        );
        Some(bar)
    } else {
        None
    };

    let mut tasks = FuturesUnordered::new();
    for sub in subdomains {
        let semaphore = semaphore.clone();
        let resolver = resolver.clone();
        let netmap = netmap.clone();
        tasks.push(async move {
            let permit = semaphore.acquire_owned().await.unwrap();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            let result = resolve_host(&sub, &resolver, &netmap).await;
            drop(permit);
            result
        });
    }

    let mut results = Vec::new();
    let mut real = 0u64;
    let mut protected = 0u64;
    while let Some(result) = tasks.next().await {
        if result.status == HostStatus::Found {
            if !result.ips.is_empty() {
                real += 1;
            }
            if !result.protected.is_empty() {
                protected += 1;
            }
        }
        if let Some(bar) = &progress {
            bar.inc(1);
            bar.set_message(format!("real={real} protected={protected}"));
        }
        results.push(result);
    }
    if let Some(bar) = progress {
        bar.finish_and_clear();
    }
    results.sort_by(|a, b| a.subdomain.cmp(&b.subdomain));
    results
}
