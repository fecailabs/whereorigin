use hickory_resolver::TokioAsyncResolver;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct Resolver {
    inner: Arc<TokioAsyncResolver>,
}

impl Resolver {
    pub fn system(timeout: Duration) -> Self {
        let mut opts = ResolverOpts::default();
        opts.timeout = timeout;
        opts.attempts = 2;
        opts.num_concurrent_reqs = 0;
        let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), opts);
        Self {
            inner: Arc::new(resolver),
        }
    }

    pub fn with_nameservers(servers: &[IpAddr], timeout: Duration) -> Self {
        use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig};
        let group = NameServerConfigGroup::from_ips_clear(servers, 53, true);
        let config = ResolverConfig::from_parts(None, Vec::new(), group);
        let mut opts = ResolverOpts::default();
        opts.timeout = timeout;
        opts.attempts = 2;
        opts.num_concurrent_reqs = 0;
        let resolver = TokioAsyncResolver::tokio(config, opts);
        Self {
            inner: Arc::new(resolver),
        }
    }

    pub async fn lookup_a(&self, host: &str) -> Vec<IpAddr> {
        match self.inner.ipv4_lookup(host).await {
            Ok(r) => r.into_iter().map(|a| IpAddr::V4(a.0)).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub async fn lookup_aaaa(&self, host: &str) -> Vec<IpAddr> {
        match self.inner.ipv6_lookup(host).await {
            Ok(r) => r.into_iter().map(|a| IpAddr::V6(a.0)).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub async fn lookup_all(&self, host: &str) -> Vec<IpAddr> {
        let (a, aaaa) = tokio::join!(self.lookup_a(host), self.lookup_aaaa(host));
        let mut out = a;
        for ip in aaaa {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    pub async fn lookup_cname(&self, host: &str) -> Vec<String> {
        use hickory_proto::rr::RecordType;
        match self.inner.lookup(host, RecordType::CNAME).await {
            Ok(r) => r
                .record_iter()
                .filter_map(|rec| rec.data().and_then(|d| d.as_cname()).map(|c| c.to_utf8()))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    pub async fn lookup_txt(&self, host: &str) -> Vec<String> {
        match self.inner.txt_lookup(host).await {
            Ok(r) => r
                .into_iter()
                .map(|txt| {
                    txt.iter()
                        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                        .collect::<Vec<_>>()
                        .join("")
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    pub async fn lookup_mx(&self, host: &str) -> Vec<String> {
        match self.inner.mx_lookup(host).await {
            Ok(r) => r
                .into_iter()
                .map(|mx| mx.exchange().to_utf8().trim_end_matches('.').to_string())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    pub async fn lookup_ns(&self, host: &str) -> Vec<String> {
        match self.inner.ns_lookup(host).await {
            Ok(r) => r
                .into_iter()
                .map(|ns| ns.0.to_utf8().trim_end_matches('.').to_string())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    pub async fn reverse(&self, ip: IpAddr) -> Option<String> {
        match self.inner.reverse_lookup(ip).await {
            Ok(r) => r
                .into_iter()
                .next()
                .map(|name| name.to_utf8().trim_end_matches('.').to_string()),
            Err(_) => None,
        }
    }
}
