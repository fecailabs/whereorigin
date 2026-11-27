use super::ModuleContext;
use crate::model::ModuleResult;
use futures::stream::{FuturesUnordered, StreamExt};
use serde_json::json;
use std::collections::BTreeSet;

fn candidate_names(domain: &str) -> BTreeSet<String> {
    let base = domain.to_ascii_lowercase();
    let short = base.split('.').next().unwrap_or(&base).to_string();
    let mut names = BTreeSet::new();
    names.insert(base.clone());
    names.insert(base.replace('.', "-"));
    names.insert(short.clone());
    for suffix in [
        "prod",
        "production",
        "dev",
        "staging",
        "test",
        "assets",
        "files",
        "data",
        "backup",
        "bak",
        "public",
        "private",
        "media",
        "uploads",
        "static",
        "content",
    ] {
        names.insert(format!("{short}-{suffix}"));
    }
    names
}

fn build_urls(domain: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for name in candidate_names(domain) {
        urls.push(format!("https://s3.amazonaws.com/{name}"));
        urls.push(format!("https://{name}.s3.amazonaws.com/"));
        urls.push(format!("https://storage.googleapis.com/{name}/"));
        urls.push(format!("https://{name}.blob.core.windows.net/"));
    }
    urls
}

pub async fn run(ctx: &ModuleContext) -> ModuleResult {
    let mut result = ModuleResult::default();
    let urls = build_urls(&ctx.domain);
    let checked = urls.len();
    let mut found = Vec::new();
    let mut tasks = FuturesUnordered::new();
    for url in urls {
        let client = ctx.active_client.clone();
        tasks.push(async move {
            match client.raw().head(&url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let exists = matches!(status, 200 | 400 | 403);
                    (url, status, exists)
                }
                Err(_) => (url, 0, false),
            }
        });
    }
    while let Some((url, status, exists)) = tasks.next().await {
        if exists {
            found.push(json!({"url": url, "status": status}));
        }
    }
    found.sort_by(|a, b| a["url"].as_str().cmp(&b["url"].as_str()));
    result
        .extra
        .insert("found".to_string(), serde_json::Value::Array(found));
    result.extra.insert("checked".to_string(), json!(checked));
    result
}
