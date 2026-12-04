use crate::httpx::Client;
use crate::model::Candidate;
use base64::Engine;
use reqwest::header::HOST;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct Reference {
    pub status: Option<u16>,
    pub title: Option<String>,
    pub body_hash: Option<String>,
    pub favicon_hash: Option<i32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Probe {
    pub status: Option<u16>,
    pub title: Option<String>,
    pub body_hash: Option<String>,
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn title_of(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let gt = lower[start..].find('>')? + start + 1;
    let end = lower[gt..].find("</title>")? + gt;
    let raw = &body[gt..end];
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

async fn fetch_body(
    client: &Client,
    url: &str,
    host: Option<&str>,
    limit: usize,
) -> Option<(u16, Vec<u8>)> {
    let mut req = client.raw().get(url);
    if let Some(h) = host {
        req = req.header(HOST, h);
    }
    let resp = req.send().await.ok()?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.ok()?;
    let slice = if bytes.len() > limit {
        bytes[..limit].to_vec()
    } else {
        bytes.to_vec()
    };
    Some((status, slice))
}

pub async fn reference(client: &Client, domain: &str) -> Reference {
    let mut reference = Reference::default();
    match fetch_body(client, &format!("https://{domain}/"), Some(domain), 8192).await {
        Some((status, body)) => {
            reference.status = Some(status);
            let text = String::from_utf8_lossy(&body);
            reference.title = title_of(&text);
            reference.body_hash = Some(sha256_hex(&body));
        }
        None => {
            reference.error = Some("unreachable".to_string());
        }
    }
    if let Some((_, data)) = fetch_body(
        client,
        &format!("https://{domain}/favicon.ico"),
        Some(domain),
        1 << 20,
    )
    .await
    {
        reference.favicon_hash = Some(mmh3_favicon(&data));
    }
    reference
}

pub async fn probe(client: &Client, ip: &str, host: &str, timeout: Duration) -> Option<Probe> {
    let _ = timeout;
    let (status, body) = fetch_body(client, &format!("https://{ip}/"), Some(host), 8192).await?;
    let text = String::from_utf8_lossy(&body);
    Some(Probe {
        status: Some(status),
        title: title_of(&text),
        body_hash: Some(sha256_hex(&body)),
    })
}

pub fn compare(probe: &Probe, reference: &Reference) -> (f64, Vec<String>) {
    let mut score = 0.0;
    let mut reasons = Vec::new();
    if let (Some(a), Some(b)) = (probe.status, reference.status) {
        if a == b {
            score += 0.1;
        }
    }
    if let (Some(a), Some(b)) = (&probe.title, &reference.title) {
        if !a.is_empty() && !b.is_empty() {
            if a == b {
                score += 0.5;
                reasons.push("title".to_string());
            } else if a.contains(b.as_str()) || b.contains(a.as_str()) {
                score += 0.2;
                reasons.push("title-partial".to_string());
            }
        }
    }
    if let (Some(a), Some(b)) = (&probe.body_hash, &reference.body_hash) {
        if a == b {
            score += 0.2;
            reasons.push("body".to_string());
        }
    }
    (score, reasons)
}

pub fn to_candidate(ip: &str, probe: &Probe, score: f64, reasons: Vec<String>) -> Candidate {
    Candidate {
        ip: ip.to_string(),
        status: probe.status,
        title: probe.title.clone(),
        body_hash: probe.body_hash.clone(),
        confidence: (score * 100.0).round() / 100.0,
        reasons,
    }
}

pub fn mmh3_favicon(data: &[u8]) -> i32 {
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    let mut wrapped = String::with_capacity(encoded.len() + encoded.len() / 76 + 2);
    for (i, ch) in encoded.chars().enumerate() {
        if i > 0 && i % 76 == 0 {
            wrapped.push('\n');
        }
        wrapped.push(ch);
    }
    wrapped.push('\n');
    murmur3_x86_32(wrapped.as_bytes(), 0)
}

fn murmur3_x86_32(data: &[u8], seed: u32) -> i32 {
    let c1: u32 = 0xcc9e_2d51;
    let c2: u32 = 0x1b87_3593;
    let mut h1 = seed;
    let nblocks = data.len() / 4;
    for i in 0..nblocks {
        let base = i * 4;
        let mut k1 =
            u32::from_le_bytes([data[base], data[base + 1], data[base + 2], data[base + 3]]);
        k1 = k1.wrapping_mul(c1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(c2);
        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = &data[nblocks * 4..];
    let mut k1: u32 = 0;
    if tail.len() >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k1 ^= tail[0] as u32;
        k1 = k1.wrapping_mul(c1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(c2);
        h1 ^= k1;
    }
    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1 as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur3_known_vectors() {
        assert_eq!(murmur3_x86_32(b"", 0), 0);
        assert_eq!(murmur3_x86_32(b"hello", 0), 613153351);
        assert_eq!(murmur3_x86_32(b"whereorigin", 0), 1433938453);
    }

    #[test]
    fn title_extraction() {
        assert_eq!(
            title_of("<html><head><TITLE> Hello World </TITLE></head>"),
            Some("Hello World".to_string())
        );
        assert_eq!(title_of("<html>no title here</html>"), None);
    }

    #[test]
    fn compare_rewards_matching_title() {
        let reference = Reference {
            status: Some(200),
            title: Some("Acme".to_string()),
            body_hash: Some("abc".to_string()),
            favicon_hash: None,
            error: None,
        };
        let probe = Probe {
            status: Some(200),
            title: Some("Acme".to_string()),
            body_hash: Some("abc".to_string()),
        };
        let (score, reasons) = compare(&probe, &reference);
        assert!(score >= 0.8);
        assert!(reasons.contains(&"title".to_string()));
        assert!(reasons.contains(&"body".to_string()));
    }
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn handshake_fingerprint(domain: &str) -> Option<String> {
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAny))
        .with_no_client_auth();
    let server = rustls::pki_types::ServerName::try_from(domain)
        .ok()?
        .to_owned();
    let mut connection = rustls::ClientConnection::new(std::sync::Arc::new(config), server).ok()?;
    let mut socket = std::net::TcpStream::connect((domain, 443)).ok()?;
    let _ = socket.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = socket.set_write_timeout(Some(Duration::from_secs(10)));
    let mut stream = rustls::Stream::new(&mut connection, &mut socket);
    use std::io::Write;
    let request = format!("GET / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(request.as_bytes());
    let _ = stream.flush();
    let certs = connection.peer_certificates()?;
    let leaf = certs.first()?;
    Some(sha256_hex(leaf.as_ref()))
}

pub async fn cert_fingerprint(domain: &str) -> Option<String> {
    let domain = domain.to_string();
    tokio::task::spawn_blocking(move || handshake_fingerprint(&domain))
        .await
        .ok()?
}
