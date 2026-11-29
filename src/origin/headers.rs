use crate::dnsx::Resolver;
use crate::httpx::Client;
use crate::model::{FaviconHash, HeaderLeak};
use crate::recon::fingerprint;
use crate::util;
use reqwest::header::HOST;

const LEAK_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-real-ip",
    "x-client-ip",
    "x-remote-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "x-forwarded-host",
    "via",
    "x-cache",
    "x-served-by",
    "x-backend-server",
    "x-origin-server",
    "server",
];

pub struct HeaderInfo {
    pub leaks: Vec<HeaderLeak>,
}

pub async fn inspect_headers(client: &Client, domain: &str) -> HeaderInfo {
    let mut leaks = Vec::new();
    let url = format!("https://{domain}/");
    if let Ok(resp) = client.raw().get(&url).header(HOST, domain).send().await {
        for (name, value) in resp.headers().iter() {
            let key = name.as_str().to_ascii_lowercase();
            if LEAK_HEADERS.contains(&key.as_str()) {
                let raw = value.to_str().unwrap_or("").to_string();
                let ip = util::extract_ips(&raw).into_iter().next();
                leaks.push(HeaderLeak {
                    header: key,
                    ip,
                    raw,
                });
            }
        }
        if let Ok(body) = resp.text().await {
            for ip in util::extract_ips(&body) {
                if !util::is_public_str(&ip) {
                    continue;
                }
                leaks.push(HeaderLeak {
                    header: "body".to_string(),
                    ip: Some(ip.clone()),
                    raw: ip,
                });
            }
        }
    }
    HeaderInfo { leaks }
}

pub async fn favicon(client: &Client, domain: &str) -> FaviconHash {
    let mut result = FaviconHash::default();
    let url = format!("https://{domain}/favicon.ico");
    if let Ok(resp) = client.raw().get(&url).header(HOST, domain).send().await {
        if let Ok(bytes) = resp.bytes().await {
            use md5::{Digest, Md5};
            let mut hasher = Md5::new();
            hasher.update(&bytes);
            result.md5 = Some(
                hasher
                    .finalize()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            );
            result.shodan = Some(fingerprint::mmh3_favicon(&bytes));
        }
    }
    result
}

const BACKEND_PATTERNS: &[(&str, &[&str])] = &[
    (
        "aws",
        &[".amazonaws.com", ".cloudfront.net", ".elb.amazonaws.com"],
    ),
    (
        "azure",
        &[
            ".azurefd.net",
            ".azureedge.net",
            ".trafficmanager.net",
            ".cloudapp.azure.com",
        ],
    ),
    (
        "gcp",
        &[".appspot.com", ".googleapis.com", ".cloud.goog", ".run.app"],
    ),
    ("heroku", &[".herokudns.com", ".herokuapp.com"]),
    ("shopify", &[".myshopify.com"]),
    ("github", &[".github.io"]),
    ("netlify", &[".netlify.app", ".netlify.com"]),
    ("vercel", &[".vercel.app", ".now.sh"]),
    ("wordpress", &[".wordpress.com"]),
    ("squarespace", &[".squarespace.com"]),
    ("bunnynet", &[".b-cdn.net", ".bunnycdn.com"]),
    ("fastly", &[".fastly.net", ".fastly-insights.com"]),
    ("cloudflare", &[".cloudflare.net"]),
];

pub async fn cname_chain(resolver: &Resolver, domain: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let mut current = domain.to_string();
    for _ in 0..10 {
        let records = resolver.lookup_cname(&current).await;
        let next = match records.into_iter().next() {
            Some(n) => util::normalize_host(&n),
            None => break,
        };
        if chain.contains(&next) {
            break;
        }
        chain.push(next.clone());
        current = next;
    }
    chain
}

pub fn detect_backend(chain: &[String]) -> Option<String> {
    for cname in chain {
        let lower = cname.to_ascii_lowercase();
        for (provider, patterns) in BACKEND_PATTERNS {
            if patterns.iter().any(|p| lower.contains(p)) {
                return Some((*provider).to_string());
            }
        }
    }
    None
}
