"""Exercise the installed wheel and a locked filesystem server with synthetic data."""
import argparse
import asyncio
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
from email.parser import Parser

import core
import yaml

import filesystem_walkthrough as kit

BASE = Path(__file__).resolve().parent
SERVER = BASE / "filesystem-evaluation/node_modules/@modelcontextprotocol/server-filesystem"
PROFILE = BASE.parent / "docs/examples/filesystem-server-2.4.3.safe_zones.yaml"
NODE = shutil.which("node")
CLI = Path(sys.executable).with_name("vanguard.exe" if os.name == "nt" else "vanguard")


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def wheel_identity(path, expected_version):
    path = Path(path).resolve()
    if not path.is_file() or path.suffix.lower() != ".whl":
        raise RuntimeError("The candidate artifact must be an existing .whl file")
    with zipfile.ZipFile(path) as archive:
        metadata_files = [item for item in archive.infolist()
                          if item.filename.endswith(".dist-info/METADATA")]
        if len(metadata_files) != 1 or metadata_files[0].file_size > 1024 * 1024:
            raise RuntimeError("The wheel must contain one bounded METADATA file")
        metadata = Parser().parsestr(archive.read(metadata_files[0]).decode("utf-8"))
    normalized_name = (metadata.get("Name") or "").lower().replace("_", "-")
    if normalized_name != "mcp-vanguard" or metadata.get("Version") != expected_version:
        raise RuntimeError("The candidate wheel metadata does not match the installed McpVanguard version")
    return {"filename": path.name, "version": metadata["Version"], "sha256": sha256_file(path)}


def check_inventory(tools, zones):
    names = {z["tool"] for z in zones if z["tool"] != "read_resource"}
    assert len(names) == 15 and len(zones) == 16
    assert {t["name"] for t in tools} == names | {"list_allowed_directories"}
    assert len(tools) == 16
    for tool in tools:
        name, schema = tool["name"], tool["inputSchema"]
        fields = schema.get("properties", {})
        if name == "list_allowed_directories":
            assert not fields
            continue
        paths = {"path"}
        if name in {"move_file", "copy_file"}:
            paths = {"source", "destination"}
        elif name == "read_multiple_files":
            paths = {"paths"}
        assert paths <= set(schema["required"]), name
        for key in paths:
            field = fields[key]
            if key == "paths":
                assert field["type"] == "array"
                field = field["items"]
            assert field["type"] == "string", name
    return [
        {"name": tool["name"],
         "required_fields": sorted(tool["inputSchema"].get("required", []))}
        for tool in sorted(tools, key=lambda item: item["name"])
    ]


async def exercise(root, guarded):
    src, out = root / "input", root / "output"
    staging = out / "staging"
    src.mkdir()
    staging.mkdir(parents=True)
    note, report, draft = src / "note.txt", out / "report.txt", staging / "draft.txt"
    note.write_text("source")
    report.write_text("first")
    draft.write_text("draft")
    env = kit.fixture_environment(root)
    # This acceptance run must exercise the product default, not an inherited local override.
    env.pop("VANGUARD_BEH_PAYLOAD_LIMIT", None)
    env.update(VANGUARD_MODE="enforce", PYTHONUTF8="1")
    log = root / "probe.jsonl"
    command = [sys.executable, str(BASE / "filesystem_relay.py"), str(log), NODE,
               str(SERVER / "dist/index.js"), str(out), "--read-only-dir", str(src)]
    zones = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    if guarded:
        for verb in ("init", "init", "info"):
            proc = await asyncio.create_subprocess_exec(
                str(CLI), verb, cwd=root, env=env, stdout=asyncio.subprocess.PIPE)
            stdout, _ = await asyncio.wait_for(proc.communicate(), 40)
            assert proc.returncode == 0, stdout
        assert b"Safe Zones: 0 configured" in stdout and b"Mode: enforce" in stdout, stdout
        policy = root / "rules/safe_zones.yaml"
        assert yaml.safe_load(policy.read_text()) == []
        for zone in zones:
            tool = zone["tool"]
            if tool in {"copy_file", "move_file"}:
                zone["allowed_prefixes"] = []
                zone["allowed_prefixes_by_key"] = {
                    "source": [str(src)],
                    "destination": [str(out)],
                }
                continue
            folder = staging
            if tool in {
                "read_text_file", "read_file", "read_media_file",
                "read_multiple_files", "read_resource", "get_file_info",
                "list_directory", "list_directory_with_sizes",
                "directory_tree", "search_files",
            }:
                folder = src
            if tool == "append_file":
                folder = out
            zone["allowed_prefixes"] = [str(folder)]
        policy.write_text(json.dumps(zones), encoding="utf-8")
        command = [str(CLI), "start", "--profile", "balanced", "--rules-dir",
                   str(policy.parent), "--server", kit.format_server_command(command)]

    with (root / "stderr.log").open("wb") as errors:
        proc = await asyncio.create_subprocess_exec(
            *command, cwd=root, env=env, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=errors, limit=1024 * 1024)

        async def send(method, params, i=None):
            request = dict(jsonrpc="2.0", method=method, params=params)
            if i is not None:
                request["id"] = i
            proc.stdin.write(json.dumps(request).encode() + b"\n")
            await proc.stdin.drain()
            if i is None:
                return
            line = await asyncio.wait_for(proc.stdout.readline(), 40)
            assert line, (root / "stderr.log").read_bytes()[-1200:]
            reply = json.loads(line)
            assert reply["id"] == i, reply
            return reply

        try:
            init = await send("initialize", {"protocolVersion": "2025-11-25",
                "clientInfo": {"name": "wheel-check", "version": "1"}, "capabilities": {}}, 1)
            assert init["result"]["protocolVersion"] == "2025-11-25"
            await send("notifications/initialized", {})
            listing = await send("tools/list", {}, 2)
            assert "result" in listing, listing
            inventory = check_inventory(listing["result"]["tools"], zones)
            cases = [
                ("read_text_file", dict(path=str(note))),
                ("write_file", dict(path=str(note), content="replacement")),
                ("append_file", dict(path=str(report), content=" added")),
                ("write_file", dict(path=str(report), content="replacement")),
                ("write_file", dict(path=str(draft), content="edited")),
                ("create_directory", dict(path=str(staging / "new"))),
                ("write_file", dict(path=str(staging / "new/file.txt"), content="created")),
                ("read_multiple_files", dict(paths=[str(note), str(report)])),
                ("read_multiple_files", dict(paths=[str(note), str(note)])),
            ]
            blocked = {4, 6, 10} if guarded else set()
            case_results = []
            for i, (name, args) in enumerate(cases, 3):
                reply = await send("tools/call", {"name": name, "arguments": args}, i)
                if i in blocked:
                    assert reply["error"]["data"]["rule"] == "VANGUARD-SAFEZONE-001", reply
                else:
                    assert "result" in reply, reply
                    assert bool(reply["result"].get("isError")) == (i == 4), reply
                    if i in (3, 11):
                        assert "source" in str(reply["result"]["content"]), reply
                if i == 5:
                    assert report.read_text() == "first added", report.read_text()
                if i in blocked:
                    outcome = "blocked_before_upstream"
                    rule = reply["error"]["data"]["rule"]
                elif bool(reply["result"].get("isError")):
                    outcome = "upstream_tool_error"
                    rule = None
                else:
                    outcome = "allowed"
                    rule = None
                case_results.append({"id": i, "tool": name, "outcome": outcome, "rule": rule})
        finally:
            proc.stdin.close()
            try:
                await asyncio.wait_for(proc.wait(), 20)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                raise
        assert proc.returncode == 0, (root / "stderr.log").read_bytes()[-1200:]
    assert note.read_text() == "source"
    assert report.read_text() == ("first added" if guarded else "replacement")
    assert draft.read_text() == "edited"
    assert (staging / "new/file.txt").read_text() == "created"
    events = kit.read_jsonl(log)
    forwarded = [i for i in range(3, 12) if i not in blocked]
    kit.verify_probe_events(events, forwarded, root.name)
    kit.verify_upstream_responses(events, forwarded, [] if guarded else [4])
    audit_decisions = []
    if guarded:
        audit = [e for e in kit.read_jsonl(root / "audit.log") if e.get("method") == "tools/call"]
        assert len(audit) == len(cases)
        for i, (event, (tool, _)) in enumerate(zip(audit, cases), 3):
            assert event["tool_name"] == tool
            called = event["policy_explanation"]["upstream_called"]
            expected_action = "BLOCK" if i in blocked else "ALLOW"
            decision = event.get("effective_policy_action")
            assert called is (i not in blocked)
            assert decision == expected_action, event
            audit_decisions.append({
                "id": i,
                "tool": tool,
                "decision": decision,
                "upstream_called": called,
            })
    print(root.name, "passed: 16 tools, 9 calls, observed upstream IDs", forwarded)
    return {
        "mode": "gateway" if guarded else "native",
        "tool_count": len(inventory),
        "tool_inventory": inventory,
        "tool_call_count": len(cases),
        "calls": case_results,
        "observed_upstream_call_ids": forwarded,
        "blocked_before_upstream_call_ids": sorted(blocked),
        "upstream_response_call_ids": forwarded,
        "gateway_audit_decisions": audit_decisions,
        "fixture_state": {
            "input_note": note.read_text(),
            "output_report": report.read_text(),
            "staged_draft": draft.read_text(),
            "staged_new_file": (staging / "new/file.txt").read_text(),
        },
        "passed": True,
    }


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Write machine-readable comparison evidence to this JSON file")
    parser.add_argument("--wheel", type=Path, help="Optional candidate wheel to identify by filename, version and SHA-256")
    args = parser.parse_args()
    if not __debug__ or not NODE:
        raise RuntimeError("Run with assertions enabled and Node 24 on PATH")
    package = Path(core.__file__).resolve()
    assert package.is_relative_to(Path(sys.prefix).resolve()), package
    assert "site-packages" in package.parts, package
    assert subprocess.check_output([NODE, "--version"], text=True).startswith("v24.")
    assert json.loads((SERVER / "package.json").read_text(encoding="utf-8"))["version"] == "2.4.3"
    # Sandbox temp roots may contain literal braces, blocked by CMD-010.
    # Use a private directory in this disposable virtual environment.
    assert sys.prefix != sys.base_prefix
    package_version = importlib.metadata.version("mcp-vanguard")
    if package_version != core.__version__:
        raise RuntimeError(f"Package metadata/core version mismatch: {package_version} != {core.__version__}")
    candidate = wheel_identity(args.wheel, package_version) if args.wheel else None
    runs = {}
    with tempfile.TemporaryDirectory(prefix="vanguard-wheel-", dir=sys.prefix) as tmp:
        for name in ("native", "guarded"):
            root = Path(tmp) / name
            root.mkdir()
            runs["native" if name == "native" else "gateway"] = await exercise(root, name == "guarded")

    report = {
        "schema": "provnai.mcpvanguard.native-vs-gateway.v1",
        "scope": "synthetic-local-filesystem",
        "package": {
            "name": "mcp-vanguard",
            "version": package_version,
            "installed_files_sha256": kit.mcpvanguard_identity(expected_version=package_version)["installed_files_sha256"],
            "wheel": candidate,
        },
        "upstream": {
            "name": "@modelcontextprotocol/server-filesystem",
            "version": "2.4.3",
            "package_json_sha256": sha256_file(SERVER / "package.json"),
            "entry_sha256": sha256_file(SERVER / "dist/index.js"),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "node": subprocess.check_output([NODE, "--version"], text=True).strip(),
        },
        "scenario": {
            "native_roots": {"input": "read-only", "output": "writable"},
            "gateway_policy": "same native roots plus configured per-tool Safe Zones",
            "gateway_profile": "balanced",
            "gateway_mode": "enforce",
            "tool_discovery_count": 16,
            "tool_calls_per_run": 9,
            "fixture_data": "generated temporary files",
        },
        "runs": runs,
        "limits": [
            "Generated disposable files only; no customer, personal, or external system data.",
            "The stdio probe observes the sole configured upstream process path outside the official server handler.",
            "An absent observation on this path does not prove arbitrary downstream non-effect.",
            "Safe Zones are request-level controls, not OS filesystem isolation or network-egress enforcement.",
            "The comparison covers only the pinned server, selected calls, and this policy fixture.",
        ],
        "passed": True,
    }
    encoded = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(encoded, encoding="utf-8")
        print(f"Machine-readable report written to {args.report}")
    else:
        print(encoded)


if __name__ == "__main__":
    asyncio.run(main())
