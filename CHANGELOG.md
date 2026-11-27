# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0]

### Added
- Asynchronous subdomain resolution with per-host separation of exposed and
  provider-protected IP addresses.
- Classification against 21 CDN / WAF / anti-DDoS providers, with live range fetching
  for Cloudflare, Fastly, AWS CloudFront, Google Cloud, Gcore, Azure Front Door and
  BunnyCDN.
- Passive origin detection: CNAME and backend fingerprinting, certificate transparency
  (crt.sh, CertSpotter), passive DNS (HackerTarget, RapidDNS, AlienVault OTX), HTTP
  header and body leak inspection, favicon hashing, MX / TXT analysis and AXFR attempts.
- API-backed sources: FOFA, Shodan, Censys, Netlas, Criminal IP, ZoomEye,
  SecurityTrails and VirusTotal.
- Active reconnaissance modules: ASN / prefix sweep with response fingerprinting, cloud
  storage enumeration and body fingerprinting.
- Risk scoring with severity classification and text, Markdown and HTML reports.
- Normal, JSON and CSV output formats, custom resolvers and rate limiting.
