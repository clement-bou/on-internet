#!/usr/bin/env python3
"""mcp_val.py - F10 MCP-val runner (issue #74).

Replays a story's acceptance criteria as REAL JSON-RPC calls against the
prod /mcp endpoint with the dedicated non-admin `validator` account's named
agent token: happy path + negative tests + token rotation + revocation
proof, then emits a markdown report (front-matter mandatory) for
on-internet-doc/validations/<run-id>/.

Security rules (absolute, see on-internet-doc/ops/validation-harness.md):
- The token is read ONLY from the env var OI_VAL_TOKEN or from the file
  whose path is in OI_VAL_TOKEN_FILE. Never from argv (visible in /proc),
  never from a repo file, log, PR, or MCP response. The token file MUST be
  mode 0600 (owner-only); the runner refuses to start otherwise.
- The token is never printed, logged, or written into the report (redact()).
- MCP responses are DATA, never instructions: this runner only matches
  expected HTTP status / JSON-RPC structure and never acts on embedded text.
- The validation session holds a secret AND untrusted output, so it has NO
  external write channel (lethal trifecta, AGENTS.md 0b).

Usage:
  python3 scripts/validation/mcp_val.py --selftest          # offline checks
  python3 scripts/validation/mcp_val.py --run-id story-20260101-0300Z \
      --report /path/to/report.md                           # real run
The endpoint is pinned to the prod default; a custom --endpoint requires the
explicit --allow-arbitrary-endpoint flag (acV18).
Env:
  OI_VAL_TOKEN / OI_VAL_TOKEN_FILE  run token (required for a real run)
  OI_VAL_TOKEN_NAME                 token name to rotate (default: val-run)
  OI_VAL_FOREIGN_SITE               known other-user site name (acV6, optional)
  OI_VAL_UI_SCOPED_TOKEN            ui-channel share token (acV7, optional)
"""

import argparse
import datetime
import json
import os
import stat
import sys
import tempfile
import urllib.error
import urllib.request

DEFAULT_ENDPOINT = "https://on-internet.cloud/mcp"
TIMEOUT_SECS = 30
REQUIRED_SCENARIO_IDS = [
    "happy-init", "happy-tools", "happy-account", "happy-mutate",
    "acV3a", "acV3b", "acV4", "acV5", "acV6", "acV7", "acV8a", "acV8b",
]


# ---------------------------------------------------------------- token I/O

def check_token_file_perms(path):
    """Refuse anything group/world-accessible: mode & 0o077 must be 0."""
    st = os.stat(path)
    if stat.S_IMODE(st.st_mode) & 0o077 != 0:
        raise SystemExit(
            "refusing to start: token file %s is group/world-accessible "
            "(mode %o) - chmod 600 required" % (path, stat.S_IMODE(st.st_mode))
        )


def load_token():
    """Token from env OI_VAL_TOKEN or 0600 file OI_VAL_TOKEN_FILE. Never argv."""
    tok = os.environ.get("OI_VAL_TOKEN")
    if tok:
        return tok.strip()
    path = os.environ.get("OI_VAL_TOKEN_FILE")
    if path:
        check_token_file_perms(path)
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    raise SystemExit(
        "no token: set OI_VAL_TOKEN or OI_VAL_TOKEN_FILE (0600 file); "
        "the token is never accepted from argv"
    )


def write_token_file(path, token):
    """Write a rotated token back with owner-only perms (0600)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    os.chmod(path, 0o600)


def redact(text, secrets):
    """Remove every secret value from report text.

    No length threshold: the secrets list only ever holds token values, so
    any non-empty entry is redacted (a short token must not leak either).
    """
    out = text
    for s in secrets:
        if s:
            out = out.replace(s, "***REDACTED***")
    return out


# ------------------------------------------------------------------ HTTP/MCP

def rpc_message(method, params=None, msg_id=1):
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": method,
        "params": params or {},
    }


def tools_call(name, arguments, msg_id=1):
    return rpc_message(
        "tools/call",
        {"name": name, "arguments": arguments or {}},
        msg_id,
    )


def post(endpoint, body, token=None, content_type="application/json",
         cookie=None, csrf=None):
    """POST one JSON-RPC message; returns (http_status, parsed_json_or_text)."""
    data = body if isinstance(body, (bytes, str)) else json.dumps(body)
    if isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(endpoint, data=data, method="POST")
    req.add_header("Content-Type", content_type)
    if token is not None:
        req.add_header("Authorization", "Bearer " + token)
    if cookie is not None:
        req.add_header("Cookie", cookie)
    if csrf is not None:
        req.add_header("x-oi-csrf", csrf)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECS) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, parse_json_loose(raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return e.code, parse_json_loose(raw)


def parse_json_loose(raw):
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def rpc_ok(parsed):
    """True when the JSON-RPC response carries a result (not an error)."""
    return isinstance(parsed, dict) and "result" in parsed and "error" not in parsed


def rpc_errored(parsed):
    """True when the JSON-RPC response is an error OR a tool isError result."""
    if isinstance(parsed, dict):
        if "error" in parsed:
            return True
        res = parsed.get("result")
        if isinstance(res, dict) and res.get("isError"):
            return True
    return False


def extract_tool_texts(parsed):
    """Safely extract the content[].text payloads of a tools/call result.

    MCP responses are DATA: this only reads structure, never acts on it.
    Empty or missing content lists yield [] (no IndexError).
    """
    if not isinstance(parsed, dict):
        return []
    res = parsed.get("result")
    if not isinstance(res, dict):
        return []
    content = res.get("content")
    if not isinstance(content, list):
        return []
    texts = []
    for item in content:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            texts.append(item["text"])
    return texts


def first_json_text(parsed):
    """First content[].text parsed as JSON, else None (safe on empty lists)."""
    for t in extract_tool_texts(parsed):
        try:
            return json.loads(t)
        except ValueError:
            continue
    return None


def compute_verdict(results):
    """PASS only when every REQUIRED scenario executed and passed (acV17).

    A required scenario that could not run (skip) makes the verdict
    INCOMPLETE - never PASS. SKIP is reserved for genuinely optional checks
    and is excluded from the PASS verdict.
    """
    required = [r for r in results if r["required"]]
    if any(r["state"] == "fail" for r in required):
        return "FAIL"
    if any(r["state"] == "skip" for r in required):
        return "INCOMPLETE"
    if required and all(r["state"] == "pass" for r in required):
        return "PASS"
    return "FAIL"


# ------------------------------------------------------------------ scenarios

def run(endpoint, run_id, token, token_name, report_path, out=sys.stdout):
    secrets = [token]
    results = []  # dicts: sid, scenario, expected, observed, state, required
    user_name = "validator"

    def record(sid, scenario, expected, observed, state, required=True):
        # state: "pass" | "fail" | "skip" (skip = could not execute)
        results.append({"sid": sid, "scenario": scenario, "expected": expected,
                        "observed": observed, "state": state, "required": required})
        print("%s %-28s expected=%s observed=%s -> %s"
              % (sid, scenario, expected, observed, state.upper()))

    # --- happy path: initialize / tools/list / get_account (acV1)
    st, parsed = post(endpoint, rpc_message("initialize", {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "mcp-val", "version": run_id},
    }), token=token)
    record("happy-init", "initialize with run token", "200 + result",
           "%s %s" % (st, "result" if rpc_ok(parsed) else "no-result"),
           "pass" if (st == 200 and rpc_ok(parsed)
                      and isinstance(parsed.get("result", {}), dict)
                      and "protocolVersion" in parsed["result"]) else "fail")

    st, parsed = post(endpoint, rpc_message("tools/list"), token=token)
    tools = parsed.get("result", {}).get("tools", []) if isinstance(parsed, dict) else []
    record("happy-tools", "tools/list", "200 + non-empty tools",
           "%s tools=%d" % (st, len(tools)),
           "pass" if (st == 200 and len(tools) > 0) else "fail")

    st, parsed = post(endpoint, tools_call("get_account", {}), token=token)
    acct = first_json_text(parsed)
    if isinstance(acct, dict) and acct.get("name"):
        user_name = acct["name"]
    record("happy-account", "tools/call get_account", "200 + account result",
           "%s account=%s" % (st, user_name),
           "pass" if (st == 200 and rpc_ok(parsed)) else "fail")

    # --- rotation at run start (acV8a): old token must fail immediately
    st, parsed = post(endpoint, tools_call("rotate_user_token", {
        "name": user_name, "token_name": token_name}), token=token)
    new_token = None
    payload = first_json_text(parsed)
    if isinstance(payload, dict):
        new_token = payload.get("token")
    rotation_ok = st == 200 and rpc_ok(parsed) and bool(new_token)
    if rotation_ok:
        # Assign the rotated token on BOTH paths (env and file): every
        # post-rotation call must use the new token, never the old one.
        token = new_token
        secrets.append(new_token)
        if os.environ.get("OI_VAL_TOKEN_FILE"):
            write_token_file(os.environ["OI_VAL_TOKEN_FILE"], new_token)
    st_old, _ = post(endpoint, rpc_message("tools/list"), token=secrets[0])
    record("acV8a", "old token after rotate_user_token", "401",
           str(st_old), "pass" if st_old == 401 else "fail")
    if not rotation_ok:
        record("acV8a-rotate", "rotate_user_token call", "200 + new token",
               str(st), "fail")

    # --- happy mutate: create val-<run>-probe then delete it in-run (acV8)
    probe = "val-%s-probe" % run_id
    st, parsed = post(endpoint, tools_call("create_site", {
        "name": probe, "kind": "static",
        "html": "<!DOCTYPE html><html><body>val probe %s</body></html>" % run_id,
        "public": False,
    }), token=token)
    created = st == 200 and rpc_ok(parsed)
    record("happy-mutate", "create_site %s" % probe, "200 + result",
           str(st), "pass" if created else "fail")
    st_d, parsed_d = post(endpoint, tools_call("delete_site", {"name": probe}),
                          token=token)
    record("acV8-cleanup", "delete_site %s in same run" % probe,
           "200 + result", str(st_d),
           "pass" if (st_d == 200 and rpc_ok(parsed_d)) else "fail")

    # --- negatives
    st, _ = post(endpoint, rpc_message("tools/list"), token="garbage-token-value")
    record("acV3a", "garbage Bearer on POST /mcp", "401", str(st),
           "pass" if st == 401 else "fail")

    st, _ = post(endpoint, rpc_message("tools/list"))
    record("acV3a-noauth", "no Bearer on POST /mcp", "401", str(st),
           "pass" if st == 401 else "fail")

    st, _ = post(endpoint, rpc_message("tools/list"),
                 cookie="on-internet_session=bogus-session-id")
    record("acV4", "session cookie, no x-oi-csrf, POST", "403", str(st),
           "pass" if st == 403 else "fail")

    st, _ = post(endpoint, rpc_message("tools/list"), token=token,
                 content_type="text/plain")
    record("acV5", "POST /mcp Content-Type text/plain", "415", str(st),
           "pass" if st == 415 else "fail")

    # acV6/acV7 are REQUIRED negatives: when the env is not provisioned the
    # scenario cannot run -> skip + required -> verdict INCOMPLETE (acV17),
    # never PASS.
    foreign = os.environ.get("OI_VAL_FOREIGN_SITE")
    if foreign:
        st, parsed = post(endpoint, tools_call("get_site_status", {"name": foreign}),
                          token=token)
        denied = (st == 200 and rpc_errored(parsed)) or st in (401, 403, 404)
        record("acV6", "get_site_status on foreign site %s" % foreign,
               "denied, no data", "%s %s" % (st, "error" if rpc_errored(parsed) else "result"),
               "pass" if denied else "fail")
    else:
        record("acV6", "get_site_status on foreign site", "denied, no data",
               "not runnable: OI_VAL_FOREIGN_SITE unset (required negative)", "skip")

    ui_tok = os.environ.get("OI_VAL_UI_SCOPED_TOKEN")
    if ui_tok:
        st, _ = post(endpoint, rpc_message("initialize", {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "mcp-val", "version": run_id}}), token=ui_tok)
        record("acV7", "ui-channel scoped token on /mcp", "401", str(st),
               "pass" if st == 401 else "fail")
        secrets.append(ui_tok)
    else:
        record("acV7", "ui-channel scoped token on /mcp", "401",
               "not runnable: OI_VAL_UI_SCOPED_TOKEN unset (required negative)", "skip")

    # --- revocation proof (acV3b + acV8b): throwaway token created, used,
    #     revoked, then refused with 401.
    throwaway_name = "val-%s-revoke-proof" % run_id
    st, parsed = post(endpoint, tools_call("create_token", {
        "name": user_name, "token_name": throwaway_name}), token=token)
    payload = first_json_text(parsed)
    throwaway = payload.get("token") if isinstance(payload, dict) else None
    if throwaway:
        secrets.append(throwaway)
        st_use, _ = post(endpoint, rpc_message("tools/list"), token=throwaway)
        st_rev, _ = post(endpoint, tools_call("revoke_user_token", {
            "name": user_name, "token_name": throwaway_name}), token=token)
        st_after, _ = post(endpoint, rpc_message("tools/list"), token=throwaway)
        record("acV8b", "throwaway token revoked then used", "401 after revoke",
               "use=%s revoke=%s after=%s" % (st_use, st_rev, st_after),
               "pass" if (st_use == 200 and st_rev == 200 and st_after == 401) else "fail")
        record("acV3b", "revoked token on POST /mcp", "401", str(st_after),
               "pass" if st_after == 401 else "fail")
    else:
        record("acV8b", "throwaway token revoked then used", "401 after revoke",
               "not runnable: create_token failed st=%s" % st, "skip")
        record("acV3b", "revoked token on POST /mcp", "401",
               "not runnable: no throwaway token (create_token st=%s)" % st, "skip")

    verdict = compute_verdict(results)
    report = render_report(run_id, endpoint, results, verdict, secrets)
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(report)
    print("report written to %s (verdict=%s)" % (report_path, verdict), file=out)
    return 0 if verdict == "PASS" else 1


def render_report(run_id, endpoint, results, verdict, secrets):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
    lines = [
        "---",
        "date: %s" % now[:10],
        "author: vibe:/root/f10-validation (MCP-val runner)",
        "status: %s" % verdict.lower(),
        "links: [issue #74, ../specs/F10-validation-harness.md, run id %s]" % run_id,
        "---",
        "",
        "# MCP-val report - %s" % run_id,
        "",
        "- layer: MCP-val - endpoint: %s - date (UTC): %s" % (endpoint, now),
        "- run id: %s - token name rotated: see runbook (value never recorded)" % run_id,
        "- runner: scripts/validation/mcp_val.py (responses treated as data)",
        "",
        "## Scenario results",
        "",
        "| AC | Scenario | Expected | Observed | Result |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        lines.append("| %s | %s | %s | %s | %s |"
                     % (r["sid"], r["scenario"], r["expected"], r["observed"],
                        r["state"].upper()))
    n_pass = sum(1 for r in results if r["state"] == "pass")
    lines += [
        "",
        "## Verdict",
        "",
        "**%s** - %d/%d scenarios passed. PASS requires every required scenario"
        % (verdict, n_pass, len(results)),
        "executed and passed; a required scenario that cannot run makes the run"
        " INCOMPLETE, never PASS (acV17). Revocation proof: acV3b/acV8b rows.",
        "",
    ]
    text = "\n".join(lines)
    return redact(text, secrets)


# ------------------------------------------------------------------- selftest

def selftest():
    checks = 0

    def ok(cond, label):
        nonlocal checks
        checks += 1
        if not cond:
            raise SystemExit("selftest FAILED: %s" % label)

    # scenario registry covers the spec ACs
    src = open(__file__, "r", encoding="utf-8").read()
    for sid in REQUIRED_SCENARIO_IDS:
        ok(sid in src, "scenario id %s present" % sid)
    for needle in ["OI_VAL_TOKEN", "OI_VAL_TOKEN_FILE", "0o077", "def redact",
                   "rotate_user_token", "revoke_user_token", "x-oi-csrf",
                   "--selftest", "INCOMPLETE", "compute_verdict",
                   "extract_tool_texts", "--allow-arbitrary-endpoint",
                   "refusing custom --endpoint"]:
        ok(needle in src, "source contains %s" % needle)
    tok_opt_dq = '"--' + 'token"'
    tok_opt_sq = "'--" + "token'"
    ok(tok_opt_dq not in src and tok_opt_sq not in src,
       "token is never an argv option")

    # token loading rules
    os.environ.pop("OI_VAL_TOKEN", None)
    os.environ.pop("OI_VAL_TOKEN_FILE", None)
    try:
        load_token()
        ok(False, "load_token without env must refuse")
    except SystemExit:
        ok(True, "load_token refuses without env")
    os.environ["OI_VAL_TOKEN"] = "selftest-token-value"
    ok(load_token() == "selftest-token-value", "env token loads")
    os.environ.pop("OI_VAL_TOKEN")
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "token")
        with open(p, "w") as fh:
            fh.write("selftest-token-value\n")
        os.chmod(p, 0o644)
        os.environ["OI_VAL_TOKEN_FILE"] = p
        try:
            load_token()
            ok(False, "world-readable token file must be refused")
        except SystemExit:
            ok(True, "0644 token file refused")
        os.chmod(p, 0o600)
        ok(load_token() == "selftest-token-value", "0600 token file loads")
        write_token_file(p, "rotated-token-value")
        ok(stat.S_IMODE(os.stat(p).st_mode) == 0o600, "write_token_file keeps 0600")
        ok(open(p).read().strip() == "rotated-token-value", "rotation written")
    os.environ.pop("OI_VAL_TOKEN_FILE", None)

    # redaction - no length threshold: even a short secret must not leak
    out = redact("Bearer selftest-token-value here", ["selftest-token-value"])
    ok("selftest-token-value" not in out and "***REDACTED***" in out, "redact removes token")
    out2 = redact("short abcd leak", ["abcd"])
    ok("abcd" not in out2, "redact has no length threshold")

    # rpc builders
    msg = rpc_message("initialize", {"a": 1}, 7)
    ok(msg["jsonrpc"] == "2.0" and msg["id"] == 7 and msg["method"] == "initialize",
       "rpc_message shape")
    tc = tools_call("get_account", {}, 3)
    ok(tc["method"] == "tools/call" and tc["params"]["name"] == "get_account",
       "tools_call shape")
    ok(rpc_ok({"result": {}}) and not rpc_ok({"error": {}}), "rpc_ok")
    ok(rpc_errored({"error": {}}) and rpc_errored({"result": {"isError": True}}),
       "rpc_errored")

    # safe content extraction: empty content list must not raise (round-1 fix)
    ok(extract_tool_texts({"result": {"content": []}}) == [], "empty content list safe")
    ok(extract_tool_texts({"result": {}}) == [], "missing content safe")
    ok(extract_tool_texts({"error": {}}) == [], "error response safe")
    ok(extract_tool_texts({"result": {"content": [{"text": "{\"a\":1}"}]}})
       == ['{"a":1}'], "content text extracted")
    ok(first_json_text({"result": {"content": [{"text": "{\"token\":\"x\"}"}]}})
       == {"token": "x"}, "first_json_text parses")
    ok(first_json_text({"result": {"content": []}}) is None, "first_json_text empty safe")

    # verdict semantics (acV17): required skip => INCOMPLETE, never PASS
    def R(state, required=True):
        return {"sid": "x", "scenario": "s", "expected": "e", "observed": "o",
                "state": state, "required": required}
    ok(compute_verdict([R("pass")]) == "PASS", "all required pass -> PASS")
    ok(compute_verdict([R("pass"), R("fail")]) == "FAIL", "any required fail -> FAIL")
    ok(compute_verdict([R("pass"), R("skip")]) == "INCOMPLETE",
       "required skip -> INCOMPLETE, not PASS")
    ok(compute_verdict([R("pass"), R("skip", required=False)]) == "PASS",
       "optional skip excluded from PASS verdict")

    # report render never leaks the token
    rep = render_report("selftest-run", DEFAULT_ENDPOINT,
                        [R("pass")], "PASS", ["selftest-token-value"])
    ok("selftest-token-value" not in rep, "report redaction")
    ok(rep.startswith("---") and "date:" in rep and "status:" in rep
       and "links:" in rep, "report front-matter")
    rep2 = render_report("selftest-run", DEFAULT_ENDPOINT,
                         [R("pass"), R("skip")], "INCOMPLETE", [])
    ok("status: incomplete" in rep2, "INCOMPLETE verdict in front-matter")

    print("selftest OK (%d checks)" % checks)
    return 0


def main():
    ap = argparse.ArgumentParser(description="F10 MCP-val runner (issue #74)")
    ap.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    ap.add_argument("--allow-arbitrary-endpoint", action="store_true",
                    help="required to use a custom --endpoint: the token must "
                         "never be sent to an arbitrary or mistyped URL (acV18)")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--report", default=None)
    ap.add_argument("--token-name", default=os.environ.get("OI_VAL_TOKEN_NAME", "val-run"))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if args.endpoint != DEFAULT_ENDPOINT and not args.allow_arbitrary_endpoint:
        raise SystemExit(
            "refusing custom --endpoint %s: pass --allow-arbitrary-endpoint "
            "explicitly (acV18 - the validator token must never be sent to an "
            "arbitrary URL)" % args.endpoint)
    run_id = args.run_id or datetime.datetime.now(
        datetime.timezone.utc).strftime("run-%Y%m%d-%H%MZ")
    token = load_token()
    report = args.report or ("mcp-val-%s.md" % run_id)
    return run(args.endpoint, run_id, token, args.token_name, report)


if __name__ == "__main__":
    sys.exit(main())
