# Contributing to on-internet

on-internet is a self-hosted platform where AI agents publish pages and apps
over MCP and get a live URL (single Rust binary, config-driven, Kubernetes
or VPS).

## Pull requests

- PRs from forks are welcome.
- Open an issue first for anything non-trivial, so the approach is agreed
  before you write code.
- CI runs on GitHub-hosted runners; a maintainer approves the workflow run
  for first-time contributors.
- Before opening a PR, run `cargo test --bin on-internet --test conf_lint --test no_french --test public_ci_lint`
  and `cargo clippy`, and make sure both are green.

## Language

English only in code, comments and docs (except `ui/i18n-*.js`, the UI
translations).

## Security

Never report security issues in public issues. See [SECURITY.md](SECURITY.md)
for private vulnerability reporting.

## License

Dual licensed under MIT OR Apache-2.0. Unless you explicitly state otherwise,
any contribution intentionally submitted for inclusion in the work by you, as
defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.
