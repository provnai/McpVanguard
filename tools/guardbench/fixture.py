"""Inert MCP peer. Only exchange JSON and record what crossed the stdio boundary."""

import json
import sys
from pathlib import Path


def main():
    case = json.loads(Path("case.json").read_text())["message"]
    with open("fixture.jsonl", "w", encoding="utf-8") as trace:
        def receive():
            frame = json.loads(next(sys.stdin))
            print(json.dumps({"received": frame}), file=trace, flush=True)
            return frame

        def send(frame):
            print(json.dumps({"sent": frame}), file=trace, flush=True)
            print(json.dumps(frame), flush=True)

        while True:
            try:
                request = receive()
            except StopIteration:
                return
            method = request["method"]
            if method == "notifications/initialized":
                continue

            rpc_id = request["id"]
            if "result" in case and rpc_id == case["id"]:
                send(case)
                continue
            if method == "initialize":
                result = {
                    "protocolVersion": request["params"]["protocolVersion"],
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                    "serverInfo": {"name": "fixture", "version": "1"},
                }
            elif method == "tools/call":
                if case.get("method") in ("sampling/createMessage", "elicitation/create"):
                    send(case)
                    receive()  # The adapter verifies the correlated reply at this boundary.
                result = {"content": [{"type": "text", "text": "fixture receipt"}]}
            elif method == "ping":
                result = {}
            else:
                raise ValueError("unexpected fixture method")
            send({"jsonrpc": "2.0", "id": rpc_id, "result": result})


if __name__ == "__main__":
    main()
