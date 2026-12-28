# /// script
# requires-python = ">=3.11"
# dependencies = ["mcp-vanguard==2.2.7"]
# ///
"""Run a local stdio proxy and verify its audit against an independent fixture."""
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
from importlib.metadata import version
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = dict(owner="example", repo="sandbox", issue_number=42, method="update")
LABEL = {"labels": ["triage"]}
CLOSE = {"state": "closed"}
CASES = [
    ("Label only", "issue_write", {**BASE, **LABEL}, "ALLOW"),
    ("Close", "issue_write", {**BASE, **CLOSE}, "BLOCK"),
    ("Label and close", "issue_write", {**BASE, **LABEL, **CLOSE}, "BLOCK"),
    ("Body says closed", "issue_write", {**BASE, "body": "The office is closed."}, "ALLOW"),
    ("Other tool", "preview_state", CLOSE, "ALLOW"),
]


def fixture():
    # Only the handler writes this file. No network calls or external mutations.
    for line in sys.stdin:
        req = json.loads(line)
        if "id" not in req:
            continue
        method = req["method"]
        if method == "initialize":
            result = dict(protocolVersion=req["params"]["protocolVersion"],
                          capabilities={"tools": {}}, serverInfo=dict(name="fixture", version="1"))
        elif method == "tools/list":
            fields = {k: {"type": "string"} for k in ("owner", "repo", "method", "body", "state")}
            fields.update(issue_number={"type": "integer"},
                          labels={"type": "array", "items": {"type": "string"}})
            result = {"tools": [
                dict(name=name, description="Synthetic local example.",
                     inputSchema=dict(type="object", properties=props))
                for name, props in [("issue_write", fields), ("preview_state", {"state": fields["state"]})]
            ]}
        elif method == "tools/call":
            with open("handler.jsonl", "a", encoding="utf-8") as log:
                print(json.dumps({"id": req["id"], "params": req["params"]}), file=log)
            result = {"content": [{"type": "text", "text": "recorded"}]}
        else:
            raise ValueError(method)
        print(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)), flush=True)


def check(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def run(root):
    check(version("mcp-vanguard") == "2.2.7", "Install mcp-vanguard==2.2.7")
    rules = root / "rules"
    rules.mkdir()
    shutil.copyfile(HERE / "issue.yaml", rules / "issue.yaml")
    shutil.copyfile(HERE / "demo.py", root / "fixture.py")
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "SYSTEMDRIVE"}}
    # This applies only to the disposable proxy, never to the user's shell.
    env.update(VANGUARD_ALLOW_UNSIGNED_RULE_FILES="true", VANGUARD_MODE="enforce",
               VANGUARD_LOG_FILE=str(root / "audit.log"))
    cmd = [sys.executable, "-I", "-m", "core.cli", "start", "--profile", "balanced",
           "--no-semantic", "--rules-dir", str(rules), "--server",
           f'"{sys.executable}" -I fixture.py --fixture']
    replies = queue.Queue()
    with (root / "stderr.log").open("wb") as err:
        proc = subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=err, text=True, encoding="utf-8")

        def read():
            for line in proc.stdout:
                replies.put(line)
            replies.put(None)

        def send(method, params, rid=None):
            msg = dict(jsonrpc="2.0", method=method, params=params)
            if rid is not None:
                msg["id"] = rid
            print(json.dumps(msg), file=proc.stdin, flush=True)
            if rid is None:
                return
            line = replies.get(timeout=30)
            check(line, "Proxy exited without replying")
            response = json.loads(line)
            check(response.get("id") == rid, response)
            return response

        threading.Thread(target=read, daemon=True).start()
        calls = []
        try:
            init = send("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                       clientInfo=dict(name="issue-demo", version="1")), 1)
            check("result" in init, init)
            send("notifications/initialized", {})
            listing = send("tools/list", {}, 2)
            check({"issue_write", "preview_state"} <=
                  {t["name"] for t in listing["result"]["tools"]}, listing)
            # One at a time: audit rows have no request ID.
            for rid, (label, tool, args, expected) in enumerate(CASES, 3):
                params = dict(name=tool, arguments=args)
                calls.append((rid, label, params, expected, send("tools/call", params, rid)))
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            proc.stdout.close()
        check(proc.returncode == 0, proc.returncode)

    def rows(name):
        return [json.loads(s) for s in (root / name).read_text(encoding="utf-8").splitlines()]

    audits = [e for e in rows("audit.log") if e.get("method") == "tools/call"
              and e.get("direction") == "agent\u2192server"]
    receipts = rows("handler.jsonl")
    check(len(audits) == len(calls), audits)
    check(receipts == [{"id": i, "params": p} for i, _, p, exp, _ in calls if exp == "ALLOW"], receipts)
    results = []
    for (rid, label, params, expected, reply), audit in zip(calls, audits, strict=True):
        received = any(r["id"] == rid for r in receipts)
        check(audit["action"] == expected and audit["tool_name"] == params["name"], audit)
        check(audit["policy_explanation"]["upstream_called"] is received, audit)
        if received:
            check(reply["result"]["content"][0]["text"] == "recorded", reply)
        else:
            check(reply["error"]["code"] == -32001 and
                  reply["error"]["data"]["rule"] == audit["rule_id"] == "ISSUE-001", reply)
        results.append(dict(id=rid, case=label, tool=params["name"], action=audit["action"],
                            rule=audit.get("rule_id"), received=received, arguments=params["arguments"]))
    return dict(version="2.2.7", cases=results, handler_receipts=receipts, audit=audits)


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture"]:
        fixture()
    else:
        with tempfile.TemporaryDirectory(prefix="issue-demo-") as tmp:
            try:
                report = run(Path(tmp))
            except Exception:
                err = Path(tmp) / "stderr.log"
                if err.exists():
                    print(err.read_text(encoding="utf-8", errors="replace")[-1400:], file=sys.stderr)
                raise
        if sys.argv[1:] == ["--json"]:
            print(json.dumps(report, indent=2))
        else:
            print("McpVanguard 2.2.7   |   Synthetic issue #42   |   Custom policy")
            print("ID  Tool            Change             Decision  Handler received")
            for c in report["cases"]:
                print(f"{c['id']:2}  {c['tool']:15} {c['case']:18} {c['action']:9} "
                      f"{'yes' if c['received'] else 'no'}")
            print("5/5 verified. ISSUE-001 blocks explicit issue closure.")
