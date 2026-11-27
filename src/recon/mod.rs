pub mod api;
pub mod asnsweep;
pub mod bodyfingerprint;
pub mod cloudstorage;
pub mod fingerprint;

use crate::config::Keys;
use crate::httpx::Client;
use crate::model::ModuleResult;
use crate::netmap::NetworkMap;
use std::sync::Arc;

pub struct ModuleContext {
    pub domain: String,
    pub netmap: Arc<NetworkMap>,
    pub client: Client,
    pub active_client: Client,
    pub keys: Keys,
    pub seed_ips: Vec<String>,
    pub sample: bool,
    pub max_ips: usize,
    pub max_prefixes: usize,
    pub concurrency: usize,
}

pub async fn run(name: &str, ctx: &ModuleContext) -> Option<(String, ModuleResult)> {
    match name {
        "asn" => Some(("asnsweep".to_string(), asnsweep::run(ctx).await)),
        "cloud" => Some(("cloudstorage".to_string(), cloudstorage::run(ctx).await)),
        "body" => Some((
            "bodyfingerprint".to_string(),
            bodyfingerprint::run(ctx).await,
        )),
        "fofa" => Some(("fofa".to_string(), passive_module(ctx, "fofa").await)),
        "shodan" => Some(("shodan".to_string(), passive_module(ctx, "shodan").await)),
        "censys" => Some(("censys".to_string(), passive_module(ctx, "censys").await)),
        "netlas" => Some(("netlas".to_string(), passive_module(ctx, "netlas").await)),
        "criminalip" => Some((
            "criminalip".to_string(),
            passive_module(ctx, "criminalip").await,
        )),
        "zoomeye" => Some(("zoomeye".to_string(), passive_module(ctx, "zoomeye").await)),
        _ => None,
    }
}

async fn passive_module(ctx: &ModuleContext, name: &str) -> ModuleResult {
    let mut result = ModuleResult::default();
    let hit = match name {
        "fofa" => api::fofa::fetch(&ctx.client, &ctx.domain, &ctx.keys.fofa, 1000).await,
        "shodan" => match ctx.keys.shodan.key.as_deref() {
            Some(k) => api::shodan::fetch(&ctx.client, &ctx.domain, k, 5).await,
            None => None,
        },
        "censys" => api::censys::fetch(&ctx.client, &ctx.domain, &ctx.keys.censys, 5).await,
        "netlas" => match ctx.keys.netlas.key.as_deref() {
            Some(k) => api::netlas::fetch(&ctx.client, &ctx.domain, k, 200).await,
            None => None,
        },
        "criminalip" => match ctx.keys.criminalip.key.as_deref() {
            Some(k) => api::criminalip::fetch(&ctx.client, &ctx.domain, k, 10).await,
            None => None,
        },
        "zoomeye" => match ctx.keys.zoomeye.key.as_deref() {
            Some(k) => api::zoomeye::fetch(&ctx.client, &ctx.domain, k, 5).await,
            None => None,
        },
        _ => None,
    };
    match hit {
        Some(hit) => {
            let pairs: Vec<_> = hit.pairs.into_iter().collect();
            result.extra.insert(
                "pairs".to_string(),
                serde_json::to_value(pairs).unwrap_or_default(),
            );
            result.extra.insert(
                "ips".to_string(),
                serde_json::to_value(hit.ips.into_iter().collect::<Vec<_>>()).unwrap_or_default(),
            );
        }
        None => {
            result.error = Some("not configured or request failed".to_string());
        }
    }
    result
}
