# scripts/validation — F10 validation harness (issue #74)

Real post-deploy validation lane for story PRs. Spec (EARS acV1-acV16):
`on-internet-doc/specs/F10-validation-harness.md`. Runbook (validator
account + token lifecycle, owner steps):
`on-internet-doc/ops/validation-harness.md`. Reports:
`on-internet-doc/validations/<run-id>/` (template: `validations/TEMPLATE.md`).

- `mcp_val.py` — MCP-val runner: real JSON-RPC calls to prod `/mcp` with the
  validator account's named agent token (env `OI_VAL_TOKEN` or 0600 file
  `OI_VAL_TOKEN_FILE` — never argv; the runner refuses group/world-readable
  token files). Happy path + negatives (401 garbage/no/revoked Bearer, 403
  cookie-without-`x-oi-csrf`, 415 non-JSON, foreign-site denial, non-mcp
  scoped token 401), per-run token rotation (old token proven 401) and
  revocation proof (throwaway token revoked, proven 401). Emits a
  front-matter markdown report. Offline checks:
  `python3 scripts/validation/mcp_val.py --selftest`.
- `ui_val.md` — UI-val driver instructions: Firefox MCP drives the story UI
  on the ADR-0014 preview slot else prod synthetic-only, deterministic
  asserts only (URL / accessibility-tree element / zero console errors /
  screenshots), LLM drives never judges.
- Nightly drift on main now lives in the private `clement-bou/on-internet-ops`
  repo (`validation.yml` there, on its own runner instance — non-blocking,
  no secrets in CI); PUB-1 PR-B deleted it from this repo.

Never put a token, password, or secret-looking value in any file here, in a
report, log, or PR. The validation session holds a secret plus untrusted
output and therefore has NO external write channel (AGENTS.md 0b).
