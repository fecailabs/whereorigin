# whereorigin

```
           __                              _       _
 _      __/ /_  ___  ________  ____  _____(_)___ _(_)___
| | /| / / __ \/ _ \/ ___/ _ \/ __ \/ ___/ / __ `/ / __ \
| |/ |/ / / / /  __/ /  /  __/ /_/ / /  / / /_/ / / / / /
|__/|__/_/ /_/\___/_/   \___/\____/_/  /_/\__, /_/_/ /_/
                                         /____/

                   github.com/fecailabs
```

A fast, focused reconnaissance tool that uncovers the real origin IP addresses hidden
behind CDN, WAF and anti-DDoS layers. Written in Rust, fully asynchronous, and built
around a single idea: take every passive and active signal that can betray an origin,
correlate them, and separate the protected edge from the machine actually serving the
content.

## Demo

Passive scan against a Cloudflare-fronted domain:

![passive scan](assets/demo-passive.png)

Active and passive reconnaissance combined:

![active and passive scan](assets/demo-active.png)

## Accuracy and methodology

whereorigin is validated against an independent reference rather than by self-assessment.
For origin reconnaissance, two failure modes matter: **misses** (a real origin the tool
fails to surface) and **false positives** (an address reported as an origin that is not
one). Both are measured directly.

The reference oracle is built from maintained, industry-standard tooling —
[subfinder](https://github.com/projectdiscovery/subfinder),
[dnsx](https://github.com/projectdiscovery/dnsx) and
[httpx](https://github.com/projectdiscovery/httpx) — and applied as follows:

1. Enumerate the target's subdomains independently and resolve them to A/AAAA records.
2. Separate CDN/WAF address space from candidate origins using published provider ranges.
3. Probe each candidate with a spoofed `Host` header to confirm which addresses actually
   serve the target's content, isolating genuine origins from unrelated infrastructure.
4. Diff the oracle's corroborated origins against whereorigin's output to quantify misses
   and false positives.

Against a production, Cloudflare-fronted domain, whereorigin recovered the real
origin web servers behind the CDN — independently confirmed by direct HTTP probing — and
missed no web-serving origin. A subsequent hardening pass, driven by the same audit,
removed every over-reported artifact it surfaced (SPF CIDR network addresses, third-party
managed-mail and managed-hosting IP space) and widened passive subdomain coverage, while
preserving every confirmed origin. The audit is reproducible with the public tooling
above; see [`CHANGELOG.md`](CHANGELOG.md) for the specific corrections applied.

Where it fits: most comparable tools target a single provider (typically Cloudflare only),
depend on paid search-engine API keys to return results, or rely on data sources that are
no longer maintained. whereorigin runs keyless by default, classifies across all supported
providers in one pass, and is engineered to minimise false positives — synthetic resolver
output (NAT64, IPv4-mapped and loopback addresses), CDN edge IPs and managed third-party
infrastructure are filtered out rather than reported as origins.

## Highlights

- **Provider classification** for 23 CDN, WAF, anti-DDoS and managed-infrastructure
  networks, with live range fetching for Cloudflare, Fastly, AWS CloudFront, Google
  Cloud, Gcore, Azure Front Door and BunnyCDN, and curated offline fallback ranges for
  the rest.
- **Wordlist subdomain resolution** that separates directly exposed IPs from
  provider-protected ones, per subdomain.
- **Passive origin detection**: CNAME chain and backend fingerprinting, certificate
  transparency (crt.sh, CertSpotter), passive DNS (HackerTarget, RapidDNS, AlienVault
  OTX), HTTP header and body leak inspection, favicon hashing (MD5 and Shodan mmh3),
  MX / TXT analysis.
- **Favicon-hash pivoting**: the favicon's mmh3 hash is searched on Shodan
  (`http.favicon.hash`) and FOFA (`icon_hash`) to surface hosts serving the same icon —
  often the origin itself — which are then verified like any other candidate.
- **API-backed intelligence** when keys are supplied: FOFA, Shodan, Censys, Netlas,
  Criminal IP, ZoomEye, SecurityTrails (including historical A records) and VirusTotal.
- **Crimeflare dataset lookup** (`--crimeflare`) for previously leaked Cloudflare origin IPs.
- **Certificate-fingerprint pivoting**: the target's leaf certificate SHA-256 is computed and
  searched on Shodan (`ssl.cert.fingerprint`) to surface hosts presenting the same certificate,
  which are then verified as origin candidates.
- **Active reconnaissance** modules: ASN / prefix discovery with Host/SNI sweeping and
  response fingerprinting, cloud storage bucket enumeration, and direct body
  fingerprinting of candidate IPs.
- **Risk scoring** with automatic severity classification and human-readable reports in
  text, Markdown and HTML.
- **Multiple output formats**: coloured terminal output, JSON and CSV.

## Installation

Requires a Rust toolchain (edition 2024, Rust 1.85 or newer).

```bash
git clone https://github.com/fecailabs/whereorigin
cd whereorigin
cargo build --release
```

The resulting binary is `target/release/whereorigin`.

## Usage

Basic scan against all known providers:

```bash
whereorigin example.com
```

Scan only specific providers:

```bash
whereorigin example.com -s cloudflare -s aws
```

List supported providers:

```bash
whereorigin --list-services
```

Fast scan with JSON output:

```bash
whereorigin example.com -c 100 -o report.json -f json
```

Use custom wordlists (repeatable):

```bash
whereorigin example.com -w subs1.txt -w subs2.txt
```

Quiet mode, only exposed IPs:

```bash
whereorigin example.com -q
```

Enable passive origin detection:

```bash
whereorigin example.com --origin
```

Run active origin reconnaissance (sends probes directly to candidate IPs):

```bash
whereorigin example.com --origin --active
```

Sample one IP per discovered prefix instead of sweeping the whole range:

```bash
whereorigin example.com --origin --active --sample
```

Run only specific active modules:

```bash
whereorigin example.com --origin --active --module asn --module body
```

Disable all API-backed sources and use only free passive data:

```bash
whereorigin example.com --origin --no-api
```

Generate a human-readable report:

```bash
whereorigin example.com --origin --report md --report-output report.md
```

## API keys

API-backed sources run automatically during `--origin` when credentials are present.
Copy the example file and fill in the keys you have:

```bash
mkdir -p ~/.config/whereorigin
cp keys.toml.example ~/.config/whereorigin/keys.toml
```

The default location is `$XDG_CONFIG_HOME/whereorigin/keys.toml` (on Linux usually
`~/.config/whereorigin/keys.toml`). A different path can be given with `--keyfile`.
Any section left blank is simply skipped, so partial configurations are fine.

## Options

| Option | Description |
|--------|-------------|
| `DOMAIN` | Target domain |
| `-w, --wordlist <FILE>` | Wordlist file, repeatable (defaults to the built-in list) |
| `-c, --concurrency <N>` | Concurrent resolutions (default: 50) |
| `-r, --rate <PER_SEC>` | Resolutions per second, 0 disables throttling (default: 0) |
| `-o, --output <FILE>` | Write machine-readable output to a file |
| `-f, --format <FMT>` | Output format: `normal`, `json`, `csv` (default: normal) |
| `-s, --service <PROVIDER>` | Provider to check, repeatable (default: all) |
| `--list-services` | Show supported providers |
| `-v, --verbose` | Show discovered subdomains, CNAME chain and header leaks |
| `-q, --quiet` | Only show exposed IPs |
| `--timeout <SECS>` | Timeout for passive probes (default: 10) |
| `--origin` | Enable passive origin detection |
| `--active` | Enable active origin reconnaissance modules |
| `--module <MODULE>` | Active module: `asn`, `cloud`, `body`, `fofa`, `shodan`, `censys`, `netlas`, `criminalip`, `zoomeye` (repeatable; default: asn, cloud, body) |
| `--active-concurrency <N>` | Active probe concurrency (default: 40) |
| `--active-timeout <SECS>` | Active probe timeout (default: 5) |
| `--sample` | Sample one IP per prefix instead of sweeping |
| `--no-api` | Disable all API-backed sources |
| `--keyfile <FILE>` | Path to the API key file |
| `--crimeflare <FILE>` | Look up leaked origin IPs for the domain in a crimeflare `ipout` dataset |
| `--resolver <IP>` | Custom DNS resolver, repeatable |
| `--report <FORMAT>` | Human-readable report: `txt`, `md`, `html` |
| `--report-output <FILE>` | Report output file (default: stdout) |
| `--no-color` | Disable coloured output |

## Output

Normal output lists exposed IPs, protected hosts grouped by provider, and, with
`--origin`, origin candidates and ranges with their discovery source.

JSON output serialises the full result structure: a `results` array of per-subdomain
findings and, when origin detection is enabled, an `origins` object carrying the CNAME
chain, detected backend, certificate and passive DNS data, header leaks, favicon hashes,
MX / TXT records, PTR hints, origin candidates and ranges, and the raw output of each
active module.

CSV uses the columns `subdomain, ip, type, service`, where `type` is `real`,
`protected` or `origin`.

Human-readable reports add a severity summary and classify every finding as `critical`,
`high`, `medium`, `low` or `info`.

## Provider data accuracy

Providers marked `(live)` pull current IP ranges from official public endpoints at run
time. The rest rely on curated offline ranges compiled from public ASN and routing data;
these are approximate and may drift as providers change their networks. Always confirm a
result against the provider's own documentation when precise attribution matters.

A provider not detecting its own corporate homepage is usually expected: marketing sites
often sit on separate infrastructure. Customer sites on the platform are the intended
detection targets.

## Legal notice

This tool is intended for authorised security testing, bug bounty programs and
educational use only. Do not run it against systems you do not own or do not have
explicit written permission to test. Unauthorised scanning may be illegal in your
jurisdiction. The authors accept no liability for misuse.

## License

MIT. See [LICENSE](LICENSE).
