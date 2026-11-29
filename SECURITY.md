# Security Policy

## Reporting a vulnerability

Report privately through GitHub Security Advisories:
<https://github.com/fecailabs/whereorigin/security/advisories/new>

Please do not open a public issue for a vulnerability first.

Include what you ran, what happened, what you expected, the `whereorigin --version`
output, and the operating system and Rust toolchain you built with.

This is a small project with no paid staff and no service-level commitment. You will
get an acknowledgement and an honest answer about whether and when it can be fixed.

## What is in scope

- The tool reaching any host or endpoint the user did not ask it to, beyond the target
  domain and the documented passive and active data sources.
- Mishandling of API credentials from the key file: logging them, placing them in URLs
  or error messages, or sending them to a host other than the service they belong to.
- Output injection: a crafted DNS record, certificate, HTTP header or API response that
  escapes the terminal, JSON, CSV or report output and alters a downstream system.
- Memory-safety defects, panics on untrusted input, or denial of service triggered by a
  malicious response from a data source.
- Dependency vulnerabilities that are reachable from the tool's own code paths.

## What is not a vulnerability

- whereorigin performing reconnaissance as designed. It resolves subdomains, queries
  certificate transparency and passive DNS, inspects headers and, with `--active`, sends
  probes to candidate origins. That is its purpose; use it only against assets you are
  authorised to test.
- Results from third-party data sources being incomplete, stale or wrong. Those are other
  projects' data; the README documents that offline ranges are approximate.
- The absence of a feature that is documented as not implemented.

## Supported versions

Only the latest release and the `main` branch receive fixes. There are no backports.
