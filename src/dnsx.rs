use hickory_proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct Resolver {
    inner: Arc<TokioResolver>,
}

fn apply_options(
    builder: &mut hickory_resolver::ResolverBuilder<TokioRuntimeProvider>,
    timeout: Duration,
) {
    let options = builder.options_mut();
    options.timeout = timeout;
    options.attempts = 2;
}

impl Resolver {
    pub fn system(timeout: Duration) -> Self {
        let mut builder = TokioResolver::builder_tokio().unwrap_or_else(|_| fallback_builder());
        apply_options(&mut builder, timeout);
        Self {
            inner: Arc::new(builder.build().expect("failed to build resolver")),
        }
    }

    pub fn with_nameservers(servers: &[IpAddr], timeout: Duration) -> Self {
        let name_servers = servers
            .iter()
            .map(|ip| NameServerConfig::udp_and_tcp(*ip))
            .collect::<Vec<_>>();
        let config = ResolverConfig::from_name_servers(name_servers);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        apply_options(&mut builder, timeout);
        Self {
            inner: Arc::new(builder.build().expect("failed to build resolver")),
        }
    }

    pub async fn lookup_all(&self, host: &str) -> Vec<IpAddr> {
        match self.inner.lookup_ip(host).await {
            Ok(result) => {
                let mut out = Vec::new();
                for addr in result.iter() {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
                out
            }
            Err(_) => Vec::new(),
        }
    }

    pub async fn lookup_cname(&self, host: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(lookup) = self.inner.lookup(host, RecordType::CNAME).await {
            for record in lookup.answers() {
                if let RData::CNAME(cname) = &record.data {
                    out.push(cname.0.to_utf8());
                }
            }
        }
        out
    }

    pub async fn lookup_txt(&self, host: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(lookup) = self.inner.lookup(host, RecordType::TXT).await {
            for record in lookup.answers() {
                if let RData::TXT(txt) = &record.data {
                    let joined = txt
                        .txt_data
                        .iter()
                        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                        .collect::<Vec<_>>()
                        .join("");
                    out.push(joined);
                }
            }
        }
        out
    }

    pub async fn lookup_mx(&self, host: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(lookup) = self.inner.lookup(host, RecordType::MX).await {
            for record in lookup.answers() {
                if let RData::MX(mx) = &record.data {
                    out.push(mx.exchange.to_utf8().trim_end_matches('.').to_string());
                }
            }
        }
        out
    }

    pub async fn reverse(&self, ip: IpAddr) -> Option<String> {
        let name = reverse_name(ip);
        let lookup = self.inner.lookup(name, RecordType::PTR).await.ok()?;
        for record in lookup.answers() {
            if let RData::PTR(ptr) = &record.data {
                return Some(ptr.0.to_utf8().trim_end_matches('.').to_string());
            }
        }
        None
    }
}

fn fallback_builder() -> hickory_resolver::ResolverBuilder<TokioRuntimeProvider> {
    let name_servers = vec![
        NameServerConfig::udp_and_tcp("8.8.8.8".parse().unwrap()),
        NameServerConfig::udp_and_tcp("1.1.1.1".parse().unwrap()),
    ];
    let config = ResolverConfig::from_name_servers(name_servers);
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
}

fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            format!(
                "{}.{}.{}.{}.in-addr.arpa.",
                octets[3], octets[2], octets[1], octets[0]
            )
        }
        IpAddr::V6(v6) => {
            let mut nibbles = String::with_capacity(72);
            for octet in v6.octets().iter().rev() {
                nibbles.push_str(&format!("{:x}.{:x}.", octet & 0x0f, octet >> 4));
            }
            nibbles.push_str("ip6.arpa.");
            nibbles
        }
    }
}
