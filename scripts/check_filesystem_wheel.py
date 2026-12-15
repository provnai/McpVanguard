"""Exercise the installed wheel and a locked filesystem server with synthetic data."""
import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import core
import yaml

import filesystem_walkthrough as kit

BASE = Path(__file__).resolve().parent
SERVER = BASE / "filesystem-evaluation/node_modules/@modelcontextprotocol/server-filesystem"
PROFILE = BASE.parent / "docs/examples/filesystem-server-2.4.3.safe_zones.yaml"
NODE = shutil.which("node")
CLI = Path(sys.executable).with_name("vanguard.exe" if os.name == "nt" else "vanguard")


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
    env.update(VANGUARD_MODE="enforce", VANGUARD_BEH_PAYLOAD_LIMIT="65536", PYTHONUTF8="1")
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
            check_inventory(listing["result"]["tools"], zones)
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
    if guarded:
        audit = [e for e in kit.read_jsonl(root / "audit.log") if e.get("method") == "tools/call"]
        assert len(audit) == len(cases)
        for i, (event, (tool, _)) in enumerate(zip(audit, cases), 3):
            assert event["tool_name"] == tool
            assert event["policy_explanation"]["upstream_called"] is (i not in blocked)
    print(root.name, "passed: 16 tools, 9 calls, observed upstream IDs", forwarded)


async def main():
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
    with tempfile.TemporaryDirectory(prefix="vanguard-wheel-", dir=sys.prefix) as tmp:
        for name in ("native", "guarded"):
            root = Path(tmp) / name
            root.mkdir()
            await exercise(root, name == "guarded")


if __name__ == "__main__":
    asyncio.run(main())
