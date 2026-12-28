"""Local Jira upgrade experiment. Run from a McpVanguard checkout."""
import json, os, queue, shutil, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if not __debug__:
    raise RuntimeError("Demo requires Python assertions enabled")
ROOT = Path(__file__).resolve().parents[2]
E, U = "jira_edit_comment", "jira_update_issue"
CASES = [
    (E, dict(body="Edited")),
    (E, dict(action="edit", body="Please delete this paragraph")),
    (E, dict(action="delete")),
    (U, dict(fields='{"summary":"Triage"}')),
    (U, dict(delete_attachments="10001,10002")),
    (U, dict(delete_attachments='["10001"]')),
    (U, dict(fields='{"summary":"Mixed"}', delete_attachments="10001")),
    (U, dict(fields='{"summary":"Review delete_attachments"}')),
]
events = []


class Jira(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        events.append([self.command, path, body.decode()])
        status = 200
        data = {"id": "42", "key": "EXAMPLE-42", "fields": {
            "summary": "Example", "project": {"key": "EXAMPLE", "id": "1"},
            "attachment": [{"id": str(i), "filename": "sample.txt", "size": 20,
                            "content": f"http://127.0.0.1/{i}", "mimeType": "text/plain"}
                           for i in [10001, 10002]]}}
        if path.endswith("/field"):
            data = [{"id": "summary", "name": "Summary", "custom": False}]
        elif path.endswith("/myself"):
            data = {"name": "demo", "accountId": "123", "displayName": "Demo"}
        elif path.endswith("/serverInfo"):
            data = {"deploymentType": "Server", "version": "9.0.0"}
        elif self.command == "DELETE":
            status = 204
        elif "/comment/" in path:
            data = {"id": "90001", "body": "Edited", "author": {"displayName": "Demo"}}
        elif self.command == "PUT":
            status = 204
        payload = b"" if status == 204 else json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_PUT = do_POST = do_DELETE = do_GET


def session(version, python, ids, custom):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)
        env = {k: v for k,v in os.environ.items() if k.upper() in {
            "SYSTEMROOT", "PATH", "TEMP", "TMP", "WINDIR", "SYSTEMDRIVE", "LANG"}}
        env.update(JIRA_URL=url, JIRA_PERSONAL_TOKEN="dummy", HOME=d, USERPROFILE=d,
                   ENABLED_TOOLS=f"{E},{U}", READ_ONLY_MODE="false", PYTHONUTF8="1",
                   VANGUARD_MODE="enforce", VANGUARD_LOG_FILE=str(path/"audit.log"),
                   FASTMCP_CHECK_FOR_UPDATES="off", DO_NOT_TRACK="1")
        if custom:
            shutil.copytree(ROOT/"rules", path/"rules")
            shutil.copyfile(Path(__file__).with_name("jira.yaml"), path/"rules/jira.yaml")
            env["VANGUARD_ALLOW_UNSIGNED_RULE_FILES"] = "true"
        (path/"connector.py").write_text("""
import sys, socket
from importlib.metadata import version
def local(event, args):
    if event == 'socket.connect' and isinstance(args[1], tuple) and args[1][0] not in ('127.0.0.1','::1'):
        raise PermissionError('Local demo only')
sys.addaudithook(local)
expected = sys.argv.pop()
if version("mcp-atlassian") != expected:
    raise RuntimeError("Unexpected connector version")
from mcp_atlassian import main
main()
""")
        (path/"proxy.py").write_text(f"""
import sys
sys.path.insert(0, {str(ROOT)!r})
from core.cli import app
app()
""")
        cmd = [sys.executable, "-I", "proxy.py", "start", "--profile", "balanced",
               "--no-semantic", "--server", f'"{python}" -I connector.py {version}']
        with (path/"stderr").open("w") as err:
            p = subprocess.Popen(cmd, cwd=d, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=err, encoding="utf8")
            q = queue.Queue()

            def read():
                for line in p.stdout:
                    q.put(line)
                q.put(None)

            threading.Thread(target=read, daemon=True).start()

            def send(method, params, i=None):
                m = dict(jsonrpc="2.0", method=method, params=params)
                if i is not None:
                    m["id"] = i
                print(json.dumps(m), file=p.stdin, flush=True)
                if i is None:
                    return
                while True:
                    line = q.get(timeout=60)
                    if not line:
                        raise RuntimeError("proxy closed")
                    r = json.loads(line)
                    if "id" in r:
                        assert r["id"] == i, r
                        return r

            try:
                send("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                     clientInfo=dict(name="offline", version="1")), 1)["result"]
                send("notifications/initialized", {})
                listing = send("tools/list", {}, 2)["result"]
                assert not listing.get("nextCursor")
                schemas = {t["name"]: t["inputSchema"] for t in listing["tools"]}
                assert set(schemas) == {E, U}
                newer = version == "0.25.2"
                for tool, field in ((E,"action"),(U,"delete_attachments")):
                    assert (field in schemas[tool]["properties"]) == newer
                print(version, "custom" if custom else "packaged", list(ids), flush=True)
                rows = []
                for i in ids:
                    tool, args = CASES[i-3]
                    args = dict(args, issue_key="EXAMPLE-42")
                    if tool == E:
                        args["comment_id"] = "90001"
                    events.clear()
                    r = send("tools/call", dict(name=tool, arguments=args), i)
                    rows.append(dict(id=i, tool=tool, arguments=args, http=events.copy(), response=r))
            except Exception:
                print((path/"stderr").read_text(errors="replace")[-1700:])
                raise
            finally:
                p.stdin.close()
                try:
                    p.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
                    raise
            audit = [json.loads(l) for l in (path/"audit.log").read_text(encoding="utf8").splitlines()]
            decisions = [a for a in audit if a.get("method") == "tools/call" and a.get("direction") == "agent→server"]
            assert p.returncode == 0 and len(decisions) == len(rows)
            issue = "/rest/api/2/issue/EXAMPLE-42"
            comment = issue + "/comment/90001"
            first = "/rest/api/2/attachment/10001"
            second = "/rest/api/2/attachment/10002"
            expected = {3:[("PUT",comment)], 4:[("PUT",comment)], 5:[("DELETE",comment)],
                        6:[("PUT",issue)], 7:[("DELETE",first),("DELETE",second)],
                        8:[("DELETE",first)], 9:[("PUT",issue),("DELETE",first)], 10:[("PUT",issue)]}
            for row, decision in zip(rows, decisions):
                i = row["id"]
                rule = None
                if custom:
                    if i == 5:
                        rule = "NO-COMMENT-DELETE"
                    elif i in (7,8,9):
                        rule = "NO-ATTACHMENT-DELETE"
                    elif i == 10 and len(ids) == 8:
                        rule = "RISK-REVIEW-DISABLED"
                unsupported = not newer and not rule and i in (4,5,7,8,9)
                result = row["response"]
                row.update(decision=decision["action"], rule=decision.get("rule_id"))
                writes = [(m,path) for m,path,_ in row["http"] if m != "GET"]
                print(i, row["decision"], row["rule"] or ("connector rejected" if unsupported else "OK"), writes, flush=True)
                for method, _, body in row["http"]:
                    if method == "PUT":
                        args = row["arguments"]
                        intended = ({"body": args["body"]} if row["tool"] == E
                                    else {"fields": json.loads(args["fields"])})
                        assert json.loads(body) == intended
                assert decision["action"] == ("BLOCK" if rule else "ALLOW")
                assert row["rule"] == rule
                if rule:
                    assert result["error"]["data"]["rule"] == rule and not row["http"]
                elif unsupported:
                    assert result["result"]["isError"] and "validation" in str(result).lower() and not row["http"]
                else:
                    assert not result["result"].get("isError") and writes == expected[i]
            return dict(version=version, custom=custom, schemas=schemas, rows=rows)


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: demo.py OLD_PYTHON NEW_PYTHON [NEW_EVIDENCE_FILE]")
    with ThreadingHTTPServer(("127.0.0.1", 0), Jira) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        runs = []
        for v in (1, 2):
            for custom in (False, True):
                runs.append(session(f"0.25.{v}", sys.argv[v], range(3,11), custom))
        for ids in ((3,5),(4,7),(6,8),(9,10)):
            runs.append(session("0.25.2", sys.argv[2], ids, True))
        server.shutdown()
        if len(sys.argv) > 3:
            with open(sys.argv[3], "x", encoding="utf8") as out:
                json.dump(runs,out,indent=2)
        print("PASS: 40 calls across 8 sessions")
