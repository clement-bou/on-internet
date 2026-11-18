---
date: 2026-10-25
author: clement-bou
status: accepted
---

# ADR-0002: Path-based site URLs over wildcard subdomains

- Status: Accepted
- Date: 2026-10-24

## Context

Two URL schemes were available for the public domain (`on-internet.cloud`):
a wildcard `*.on-internet.cloud` per site (needs a wildcard TLS certificate via
DNS-01 + an OVH API token), or one route per site on the apex
(`https://on-internet.cloud/<site>/`, plain HTTP-01 certificate).

In practice, wildcard certificates made browsers flag freshly created sites as
dangerous (certificate mismatch while only one subdomain had a cert), and the
DNS-01 flow required an OVH API token the operator never created.

## Decision

Default to path-based URLs: `path_base: https://on-internet.cloud` takes
priority over `subdomain_base` in the environment config. Sites are served at
`https://on-internet.cloud/<site>/` with a single standard Let's Encrypt
certificate (webroot HTTP-01, auto-renewed). `subdomain_base` remains supported
as an opt-in.

## Consequences

- Every new site is HTTPS-valid instantly, zero per-site cert work.
- Private-site enforcement moves to the apex nginx vhost (`auth_request`
  subrequest, keyed on `$request_uri` — `$uri` does not survive subrequests).
- Wildcard certificate work is deprioritized; it can be reevaluated if
  subdomain branding becomes a product requirement.
