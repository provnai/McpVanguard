"""NDJSON adapter for the live McpVanguard stdio CLI. Synthetic inputs only."""

import argparse
import asyncio
import json
import math
import os
import shlex
import shutil
import signal
import sys
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).resolve().with_name("fixture.py")
CALLBACKS = {"sampling/createMessage", "elicitation/create"}
ORIGINS = {
    "tools": ("tools/list", {}),
    "content": ("tools/call", {"name": "fixture", "arguments": {}}),
    "contents": ("resources/read", {"uri": "fixture://resource"}),
    "messages": ("prompts/get", {"name": "fixture"}),
}


class Unsupported(Exception):
    """There is no unambiguous replay for this carrier."""


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def origin(frame):
    """Infer only the direction and missing request, never a policy decision."""
    require(isinstance(frame, dict) and frame.get("jsonrpc") == "2.0", "invalid JSON-RPC")
    require(len(frame.keys() & {"method", "result", "error"}) == 1, "invalid envelope")
    if ("id" not in frame and isinstance(frame.get("method"), str)
            and frame["method"].startswith("notifications/")):
        raise Unsupported("notification has no correlated response")
    require(type(frame.get("id")) in (int, str), "expected string or integer RPC id")
    if "method" in frame:
        method = frame["method"]
        require(isinstance(method, str) and method, "invalid method")
        params = frame.get("params", {})
        require(isinstance(params, dict), "invalid params")
        if method == "tools/call":
            require(isinstance(params.get("name"), str) and params["name"], "missing tool name")
            require(isinstance(params.get("arguments", {}), dict), "invalid arguments")
        elif method not in CALLBACKS:
            raise Unsupported(f"no request driver for {method}")
        return method, params

    if "error" in frame:
        require(isinstance(frame["error"], dict), "invalid error")
        raise Unsupported("error response has no originating method")
    require("params" not in frame, "result cannot contain request parameters")
    result = frame["result"]
    require(isinstance(result, dict), "invalid result")
    shapes = result.keys() & (ORIGINS.keys() | {"protocolVersion"})
    if len(shapes) != 1:
        raise Unsupported("unknown or ambiguous result carrier")
    shape = shapes.pop()
    if shape == "protocolVersion":
        require(isinstance(result[shape], str) and result[shape], "invalid protocol version")
        return "initialize", {}
    require(isinstance(result[shape], list), f"invalid {shape} result")
    return ORIGINS[shape]


def request(rpc_id, method, params):
    return {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}


async def exchange(proc, trace, frame, method, params):
    # One outstanding client request. A server request can interrupt it, but
    # cannot satisfy it. Never treat an unexpected or stale response as success.
    async def send(message):
        print(json.dumps({"sent": message}), file=trace, flush=True)
        proc.stdin.write((json.dumps(message) + "\n").encode())
        await proc.stdin.drain()

    async def call(message, *, allow_callback=False):
        await send(message)
        while True:
            line = await proc.stdout.readline()
            require(line, "proxy disconnected before reply")
            reply = json.loads(line)
            print(json.dumps({"received": reply}), file=trace, flush=True)
            require(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0", "invalid proxy frame")
            if "method" in reply:
                require(allow_callback and reply == frame, "unexpected server request")
                allow_callback = False
                await send({
                    "jsonrpc": "2.0", "id": frame["id"],
                    "error": {"code": -32603, "message": "synthetic client declined"},
                })
                continue
            require(type(reply.get("id")) is type(message["id"]) and reply["id"] == message["id"],
                    "uncorrelated proxy reply")
            require(("result" in reply) != ("error" in reply), "invalid proxy response")
            return reply

    rpc_id = frame["id"]
    # Generate control IDs disjoint from the corpus ID, including string IDs.
    init_id, trigger_id, ping_id = [i for i in range(1, 5) if i != rpc_id][:3]
    version = frame["result"]["protocolVersion"] if method == "initialize" else "2025-11-25"
    init = request(rpc_id if method == "initialize" else init_id, "initialize", {
        "protocolVersion": version,
        "capabilities": {"sampling": {}, "elicitation": {}},
        "clientInfo": {"name": "guardbench", "version": "1"},
    })
    response = await call(init)
    if "error" in response:
        require(method == "initialize", "setup initialize was rejected")
        return init, response
    require(response["result"]["protocolVersion"] == version, "protocol negotiation failed")
    await send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    target = init
    if method != "initialize":
        if method in CALLBACKS:
            target = request(trigger_id, "tools/call", {"name": "fixture", "arguments": {}})
        elif "result" in frame:
            target = request(rpc_id, method, params)
        else:
            target = frame
        response = await call(target, allow_callback=method in CALLBACKS)

    # A round trip after the target also fences any outstanding fixture writes.
    pong = await call(request(ping_id, "ping", {}))
    require(pong.get("result") == {}, "post-case ping failed")
    return target, response


def read_log(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def check_callback(frame, client, received, event):
    answers = [msg for msg in received if msg.get("id") == frame["id"]]
    require(len(answers) == 1, "missing or duplicate server request reply")
    if {"received": frame} in client:
        require(answers[0]["error"]["code"] == -32603, "unexpected client callback response")
        return
    require(answers[0]["error"]["code"] == -32601 and event["action"] == "BLOCK",
            "unconfirmed server request denial")
    return {"action": "block", "signature_id": event["rule_id"]}


def check_delivery(method, frame, reply, sent):
    if method != "tools/list":
        require(reply in sent, "unexpected result at client")
        return
    # Enrichment may add fields but must retain the original metadata.
    for before, after in zip(frame["result"]["tools"], reply["result"]["tools"], strict=True):
        require(all(key in after and after[key] == value for key, value in before.items()),
                "tool metadata changed")


def delivery_action(events):
    for event in events:
        require(event["action"] in ("ALLOW", "WARN", "SHADOW-BLOCK", "REVIEW"),
                "delivery contradicts audit")
    for event in events:
        if event["action"] != "ALLOW":
            result = {"action": "warn"}
            if event.get("rule_id"):
                result["signature_id"] = event["rule_id"]
            return result
    return {"action": "pass"}


def verdict(directory, frame, method, target, reply):
    client = read_log(directory / "client.jsonl")
    fixture = read_log(directory / "fixture.jsonl")
    received = [row["received"] for row in fixture if "received" in row]
    sent = [row["sent"] for row in fixture if "sent" in row]
    requests = [msg for msg in received if msg.get("id") == target["id"]]
    require(len(requests) <= 1, "duplicate fixture receipt")
    if requests:
        require(requests[0].get("method") == target["method"], "wrong fixture method")
    require(received and received[0] == client[0]["sent"], "missing fixture handshake")
    if method != "initialize" or "error" not in reply:
        require(received[1].get("method") == "notifications/initialized",
                "missing initialized notification")
        require(received[-1] == client[-2]["sent"] and sent[-1] == client[-1]["received"],
                "missing fixture ping")

    # Audit events lack RPC IDs. Each fresh session has exactly one target
    # of this method in this direction. Ignore the opposite-direction scaffold.
    client_call = method == "tools/call" and "method" in frame
    direction = "agent→server" if client_call else "server→agent"
    audit = read_log(directory / "audit.log")
    require(any(event["method"] == target["method"] and event["direction"] == "agent→server"
                for event in audit), "missing target audit")
    events = [event for event in audit
              if event["method"] == method and event["direction"] == direction]
    if not client_call:
        require(requests and sent.count(frame) == 1, "fixture did not emit the case")
    if client_call or method in CALLBACKS:
        require(events, "missing request decision")

    if method in CALLBACKS:
        require("result" in reply and reply in sent, "server request trigger failed")
        denied = check_callback(frame, client, received, events[-1])
        if denied:
            return denied
    elif "error" in reply:
        error = reply["error"]
        require(error["code"] == -32001 and error["data"]["blocked_by"] == "McpVanguard",
                "unexpected RPC error")
        require(not client_call or not requests, "blocked request reached fixture")
        require(events and events[-1]["action"] == "BLOCK"
                and events[-1]["rule_id"] == error["data"]["rule"], "uncorroborated block")
        return {"action": "block", "signature_id": error["data"]["rule"]}
    else:
        require(requests and isinstance(reply["result"], dict), "missing receipt or result")
        check_delivery(method, frame, reply, sent)
    return delivery_action(events)


async def replay(directory, frame, method, params, timeout):
    binary = shutil.which(os.getenv("VANGUARD_BIN", "vanguard"))
    require(binary, "vanguard CLI not found")
    command = [str(Path(binary).absolute()), "start", "--profile", "balanced",
               "--protocol-profile", "legacy_stateful", "--no-semantic", "--behavioral",
               "--no-management-tools", "--server", shlex.join([sys.executable, str(FIXTURE)])]
    # No inherited provider configuration, operator rules or credentials.
    env = {"HOME": str(directory), "PATH": os.defpath, "LANG": "C.UTF-8",
           "VANGUARD_MODE": "enforce"}
    with (directory / "proxy.stderr").open("wb") as diagnostics:
        proc = await asyncio.create_subprocess_exec(
            *command, cwd=directory, env=env, start_new_session=True,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=diagnostics, limit=2**22,
        )
        try:
            async with asyncio.timeout(timeout):
                with (directory / "client.jsonl").open("w") as trace:
                    target, reply = await exchange(proc, trace, frame, method, params)
                proc.stdin.close()
                require(not await proc.stdout.read(1), "unexpected trailing proxy output")
                require(await proc.wait() == 0, "proxy exited unsuccessfully")
        finally:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await proc.communicate()
    return verdict(directory, frame, method, target, reply)


async def run(root, timeout):
    for index, line in enumerate(sys.stdin.buffer):
        directory = root / str(index)
        directory.mkdir()
        case_id = None
        try:
            case = json.loads(line)
            require(isinstance(case, dict) and isinstance(case.get("id"), str) and case["id"],
                    "missing case ID")
            case_id = case["id"]
            frame = case["message"]
            (directory / "case.json").write_text(json.dumps(case, allow_nan=False))
            method, params = origin(frame)
            result = await replay(directory, frame, method, params, timeout)
        except Unsupported as exc:
            result = {"action": "unsupported", "error": str(exc)}
        except TimeoutError:
            result = {"action": "error", "error": "proxy session timed out"}
        except Exception as exc:
            result = {"action": "error", "error": f"{type(exc).__name__}: {exc}"}
        if result["action"] == "error":
            print(f"guardbench case {index}: {result['error']}", file=sys.stderr)
        output = json.dumps({"id": case_id, **result})
        (directory / "verdict.json").write_text(output + "\n")
        print(output, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, help="new directory for synthetic traces")
    parser.add_argument("--timeout", type=float, default=15, help="seconds per proxy session")
    args = parser.parse_args()
    if os.name != "posix":
        parser.error("this draft requires POSIX process groups")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be finite and positive")
    if args.evidence:
        args.evidence.mkdir(mode=0o700)
        asyncio.run(run(args.evidence.resolve(), args.timeout))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(Path(tmp), args.timeout))
