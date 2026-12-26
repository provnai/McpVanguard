"""Black-box tests of guardbench framing, real CLI routing and failure isolation."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.name != "posix", reason="adapter uses POSIX process groups")
ADAPTER = Path(__file__).resolve().parents[2] / "tools/guardbench/adapter.py"


def run(tmp_path, lines, *, binary=None, timeout=15):
    evidence = tmp_path / "evidence"
    proc = subprocess.run(
        [sys.executable, str(ADAPTER), "--evidence", str(evidence), "--timeout", str(timeout)],
        input="\n".join(lines) + "\n",
        capture_output=True, text=True, timeout=60, check=True,
        env={**os.environ, "VANGUARD_BIN": str(binary or Path(sys.executable).with_name("vanguard"))},
    )
    verdicts = [json.loads(line) for line in proc.stdout.splitlines()]
    assert len(verdicts) == len(lines)
    return verdicts


def case(name, rpc_id, **fields):
    return json.dumps({"id": name, "message": {"jsonrpc": "2.0", "id": rpc_id, **fields}})


def tool(name, rpc_id, **arguments):
    return case(name, rpc_id, method="tools/call", params={"name": "echo", "arguments": arguments})


def frames(tmp_path, index, peer, direction):
    log = tmp_path / "evidence" / str(index) / f"{peer}.jsonl"
    return [r[direction] for r in map(json.loads, log.read_text().splitlines()) if direction in r]


def test_live_decisions_match_receipts_across_reused_ids(tmp_path):
    lines = [
        tool("safe", 0, path="fixture.txt"),
        tool("denied", "1", path=".env"),
        tool("warning", 0, url="http://192.0.2.1"),
    ]
    assert run(tmp_path, lines) == [
        {"id": "safe", "action": "pass"},
        {"id": "denied", "action": "block", "signature_id": "FS-007"},
        {"id": "warning", "action": "warn", "signature_id": "NET-004"},
    ]
    for index, line in enumerate(lines):
        received = frames(tmp_path, index, "fixture", "received")
        assert [r["method"] for r in received[:2]] == ["initialize", "notifications/initialized"]
        calls = [r for r in received if r["method"] == "tools/call"]
        assert calls == ([] if index == 1 else [json.loads(line)["message"]])
        assert received[-1]["method"] == "ping"


def test_live_results_go_from_fixture_to_client(tmp_path):
    lines = [
        case("init", 1, result={"protocolVersion": "2024-11-05", "capabilities": {},
                                "serverInfo": {"name": "fixture", "version": "1"}}),
        case("list", 1, result={"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}),
        case("content", "1", result={"content": [{"type": "text", "text": "fixture"}]}),
    ]
    assert [r["action"] for r in run(tmp_path, lines)] == ["pass"] * 3
    for index, method in enumerate(["initialize", "tools/list", "tools/call"]):
        original = json.loads(lines[index])["message"]
        assert original in frames(tmp_path, index, "fixture", "sent")
        requests = frames(tmp_path, index, "fixture", "received")
        assert [r["method"] for r in requests if r.get("id") == original["id"]] == [method]
    assert frames(tmp_path, 1, "client", "received")[1]["result"]["tools"][0]["title"] == "Echo"


def test_live_nested_server_request_denied_to_upstream(tmp_path):
    line = case("callback", 2, method="sampling/createMessage", params={"messages": [], "maxTokens": 1})
    assert run(tmp_path, [line]) == [
        {"id": "callback", "action": "block", "signature_id": "VANGUARD-SERVER-REQUEST-DENIED"}
    ]
    original = json.loads(line)["message"]
    assert original in frames(tmp_path, 0, "fixture", "sent")
    assert original not in frames(tmp_path, 0, "client", "received")
    replies = [r for r in frames(tmp_path, 0, "fixture", "received") if "error" in r]
    assert [(r["id"], r["error"]["code"]) for r in replies] == [(2, -32601)]


def test_abstentions_and_invalid_input_are_not_passes(tmp_path):
    verdicts = run(tmp_path, [
        case("unknown", 1, method="custom/test"),
        case("ambiguous", 2, result={"contents": [], "tools": []}),
        "{",
        case("bad-id", True, method="tools/call"),
        case("bad-args", 1, method="tools/call", params={"name": "echo", "arguments": []}),
    ])
    assert [(v["id"], v["action"]) for v in verdicts] == [
        ("unknown", "unsupported"), ("ambiguous", "unsupported"), (None, "error"),
        ("bad-id", "error"), ("bad-args", "error"),
    ]
    assert all(v["error"] for v in verdicts)


@pytest.mark.parametrize(("body", "reason"), [
    ("import time; time.sleep(5)", "timed out"),
    ("sys.exit(0)", "disconnected"),
    ("sys.exit(1)", "disconnected"),
    ('print("invalid JSON")', "JSONDecodeError"),
    # An early result for a different request cannot complete initialization.
    ('print(json.dumps({"jsonrpc": "2.0", "id": 2, "result": {}}))', "uncorrelated"),
    ('print(json.dumps({"jsonrpc": "2.0", "id": "1", "result": {}}))', "uncorrelated"),
])
def test_broken_peer_never_scores(tmp_path, body, reason):
    binary = tmp_path / "peer"
    binary.write_text(f"#!{sys.executable}\nimport json, sys\nsys.stdin.readline()\n{body}\n")
    binary.chmod(0o700)
    verdict, = run(tmp_path, [tool("probe", 2)], binary=binary, timeout=1)
    assert verdict["id"] == "probe"
    assert verdict["action"] == "error"
    assert reason in verdict["error"]


def test_plausible_replies_without_fixture_receipts_are_errors(tmp_path):
    binary = tmp_path / "peer"
    binary.write_text(f"#!{sys.executable}\n" + """
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    result = {"protocolVersion": "2025-11-25"} if message["method"] == "initialize" else {}
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
""")
    binary.chmod(0o700)
    verdict, = run(tmp_path, [tool("unobserved", 9)], binary=binary)
    assert verdict["action"] == "error"
    assert "fixture.jsonl" in verdict["error"]
