# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Startup banner with version and project identity, shown unless `--quiet`.
- Passive subdomain sources Anubis (jldc.me) and urlscan.io, broadening discovery.
- Provider classification for Microsoft 365 / Exchange Online and Automattic /
  WordPress.com address space.

### Changed
- Upgraded the DNS stack to hickory 0.26, clearing the advisories reported against
  hickory-proto 0.24 by `cargo audit`.

### Removed
- DNS zone transfer (AXFR) attempts, along with the `hickory-client` dependency that
  pulled in the affected hickory-proto 0.24.

### Fixed
- SPF CIDR network addresses (for example the `.0` of an `ip4:...0/24` directive) are no
  longer reported as host origins.
- Third-party managed-mail (Microsoft 365 / Exchange Online) and managed-hosting
  (Automattic / WordPress.com) IP space is no longer surfaced as origin candidates.
- NAT64 and IPv4-mapped IPv6 addresses are rejected consistently across every origin
  path, not only in the public-address filter.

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
