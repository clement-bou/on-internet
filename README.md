<div align="center">

<img src="docs/assets/logo.svg" alt="on-internet" width="56">

# on-internet

**Your sysadmin, as an MCP.**<br>
Tell your AI assistant to put something online. It comes back with a live URL.

[![CI](https://github.com/clement-bou/on-internet/actions/workflows/ci.yml/badge.svg)](https://github.com/clement-bou/on-internet/actions/workflows/ci.yml) [![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%7C%20Apache--2.0-blue)](#license) [![Rust](https://img.shields.io/badge/rust-stable-orange?logo=rust)](https://www.rust-lang.org) [![MCP](https://img.shields.io/badge/MCP-streamable%20HTTP-1d1b18)](https://modelcontextprotocol.io) [![OAuth 2.1](https://img.shields.io/badge/OAuth-2.1%20%2B%20PKCE-5b6ee1)](docs/features.md#identity-and-security) [![Self-hosted](https://img.shields.io/badge/self--hosted-VPS%20%7C%20Kubernetes-45b55a)](#self-host-it)

[Website](https://on-internet.cloud) · [Features](docs/features.md) · [API & MCP tools](docs/api.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

<br>

<img src="docs/assets/hero.svg" alt="An AI assistant publishes a page through on-internet and gets a live, private URL back" width="760">

</div>

## Why on-internet

- **One sentence, one URL.** Your agent publishes an HTML page or a full app (any `Dockerfile`) and gets back a live address. No console, no YAML, no deploy pipeline to babysit.
- **Private by default.** Sites stay private until you publish them. Share with a one-shot invite link; apps can expose a UI, an API and their own MCP endpoint behind scoped tokens.
- **Real apps, safely contained.** Rootless containers with no outbound network, per-user S3 buckets with a dedicated key per app, an encrypted secrets vault, a preview slot to try changes before they go live.
- **Yours.** A single Rust binary on your own VPS or Kubernetes cluster, every change versioned in a Git repository you own. MIT or Apache-2.0.

## Connect your agent

Any MCP client that speaks streamable HTTP works. Point it at your instance with a token from the panel (shown once, at creation):

```json
{
  "mcpServers": {
    "on-internet": {
      "url": "https://<your-domain>/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

Hosted clients that cannot send a static header (such as claude.ai) connect through the built-in **OAuth 2.1** flow instead (discovery at `/.well-known/oauth-protected-resource`). Then just ask:

> *"Put this page online and share it with sam@example.com."*

The agent gets more than 50 tools: sites and apps, preview, sharing, buckets, secrets, logs, account and admin. See [the full list](docs/features.md#mcp-tools).

## Self-host it

Try it locally in a disposable, loopback-only stack (platform, S3 storage and a mail sink):

```bash
git clone https://github.com/clement-bou/on-internet && cd on-internet
scripts/dev-stack.sh start      # then open http://127.0.0.1:8181
```

It needs rootless podman, `cargo`, `python3`, `curl`, `openssl` and a local `sshd`. On first boot the admin password is written to a 0600 file under `/tmp/oi-dev-stack`. Details in [docs/local-dev.md](docs/local-dev.md).

For production, start from [`config.yaml.example`](config.yaml.example) and the assets in [`deploy/`](deploy) (nginx vhosts, hardened systemd unit, `install.sh`). `scripts/provision-vps.sh` prepares a fresh VPS. Note that the example config targets a Kubernetes environment and expects `/var/lib/on-internet` to exist, so a bare copy of it does not boot on a fresh machine: set your environment and paths first.

## Features

| | |
|---|---|
| **Publishing** | Static pages and container apps, per-user namespaces (subdomain or path), preview slot, in-place static/app conversion, archive and restore, QR codes |
| **Sharing** | Private by default, one-shot invite links, public toggle, per-channel shares (UI / API / MCP) for apps |
| **Data** | S3-compatible buckets (Garage) per user, linked per app; AEAD-encrypted secrets mounted read-only |
| **Identity** | Passwords (argon2), revocable sessions, TOTP 2FA, named agent tokens with mandatory expiry, OAuth 2.1 server |
| **Operations** | Git versioning and IaC (`on-internet apply`), quotas and profiles, audit log, app logs, metrics, nightly backups, email alerts |
| **Targets** | VPS over SSH (nginx + rootless podman) or Kubernetes |

Everything in detail: [docs/features.md](docs/features.md).

## Architecture

```mermaid
flowchart LR
    agent["AI agent (MCP client)"] -- "POST /mcp, Bearer token or OAuth 2.1" --> nginx
    browser["Browser (panels, published sites)"] -- HTTPS --> nginx
    nginx["nginx: TLS, rate limits, auth_request, vhosts"] -- "127.0.0.1:8180" --> oi

    subgraph oi["on-internet: one Rust binary"]
        rest["REST API"]
        mcp["MCP server, streamable HTTP"]
        ui["Embedded web UI (admin + user panels)"]
    end

    oi -- "SSH, deploy user" --> vps["VPS provider: webroot + nginx + rootless podman apps"]
    oi -- "kube API" --> k8s["Kubernetes provider: ConfigMap / Deployment / Service"]
    oi -- "git push, scoped deploy key" --> git["Git mirror (your repository)"]
    oi -- "S3 API, loopback" --> s3["Garage object storage, per-user buckets"]
    oi --- vault["Secrets vault: AEAD store (store 0600, key 0400)"]
```

Design decisions are recorded as [ADRs](docs/adr/).

## Built by agents, reviewed by agents

This repository is developed almost entirely by AI agents, under written rules ([AGENTS.md](AGENTS.md)): a spec with testable acceptance criteria before the code, one agent per story in its own worktree, a formal review by a different agent on every PR, an adversarial security review on sensitive changes, ratchet lints in CI, and a human-only deploy gate. How it works: [docs/how-its-built.md](docs/how-its-built.md).

## Security

Found a vulnerability? Please report it privately through GitHub's private vulnerability reporting, see [SECURITY.md](SECURITY.md). The security model is summarised in [docs/features.md](docs/features.md#security-model).

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: CI runs on GitHub-hosted runners, and outside pull requests are reviewed by the maintainer before anything runs.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
