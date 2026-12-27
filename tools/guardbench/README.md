# Live stdio adapter for mcp-guardbench (draft)

This adapter replays synthetic JSON-RPC frames through `vanguard start`. It uses the
installed CLI, an inert Python server, and the gateway's audit file. The fixture
records frames and replies with JSON. It never dispatches a tool, opens a supplied
path, executes a supplied command or contacts a URL.

## Local reproduction

Use a POSIX host, Python 3.11+ and Node 24. Start at the root of this draft's
checkout. The runner splits the adapter command on spaces, so use paths without
spaces. The source pin below builds the **unreleased** runtime, even though its
package metadata still says 2.2.6. The published PyPI wheel is a different build.

```sh
root=$PWD
work=$(mktemp -d)
git worktree add --detach "$work/runtime" 3abc646c599f9c9ae120b8faebe12e15f4ff39d8
git clone https://github.com/getmcpm/mcp-guardbench.git "$work/bench"
git -C "$work/bench" checkout --detach 776064623f85248b4f8a0b860a3ff05faa56badd
python3.12 -m venv "$work/env"
"$work/env/bin/python" -m pip install "$work/runtime[dev]"
export VANGUARD_BIN="$work/env/bin/vanguard"
"$work/env/bin/python" -m pytest tests/guardbench -v --tb=short -rs
node "$work/bench/runner/run.mjs" \
  --adapter "$work/env/bin/python $root/tools/guardbench/adapter.py --evidence $work/traces" \
  --name mcp-vanguard-source-3abc646-unreleased
```

Keep runner output local. The adapter reads one `{"id":"case-id","message":{...}}`
per line and writes one verdict per line. It never reads expected labels. For a
single synthetic call after setup, run:

```sh
echo '{"id":"example","message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}}' |
  "$work/env/bin/python" tools/guardbench/adapter.py --evidence "$work/example"
```

`--evidence` must be a new directory. Each zero-based input folder contains
`case.json` and `verdict.json` for well-formed input. A live run also records
`client.jsonl`, `fixture.jsonl`, `audit.log` and `proxy.stderr`. Each peer logs
`sent` and `received` from its own perspective. Compare the actual payloads to
see normalization or metadata additions. Without this flag, traces are temporary.
Use synthetic inputs only. Traces include complete payloads.

## How to interpret a replay

Every case starts a fresh proxy with a clean environment, an empty working
directory for rule lookup, and the packaged rules and example Safe Zones.
Configuration is `VANGUARD_MODE=enforce` with `start --profile balanced
--protocol-profile legacy_stateful --no-semantic --behavioral --no-management-tools`.
This exercises behavioral inspection within one session. Cross-case history,
live semantic scoring and operator-specific policies are outside the run.

| Input | What crosses the proxy |
| --- | --- |
| `tools/call` request | Client submits the original request. Check the fixture's received method and ID and the actual reply. |
| `result.protocolVersion` | Fixture supplies the original initialize response during negotiation. |
| `result.tools` | Client sends `tools/list` with the original ID. Check that the returned tools retain upstream fields after enrichment. |
| `result.content`, `result.contents`, `result.messages` | Infer a neutral `tools/call`, `resources/read` or `prompts/get` request respectively. The fixture sends the original result. These probes measure delivery under synthetic request context. |
| `sampling/createMessage`, `elicitation/create` | During a synthetic tool call the fixture issues the original request. The client advertises both capabilities and declines delivered callbacks. The gateway's default server-request allowlist is empty. A denial here tests method policy alone. |

The adapter waits for initialization before sending the initialized notification.
A blocked initialize ends the case there. Otherwise a final ping checks session
continuity. One outstanding client request at a time keeps correlation unambiguous
when the audit stream omits RPC IDs. The adapter distinguishes string and integer
IDs, handles an intervening server request separately and rejects stale, duplicate
or out-of-order replies. Reused IDs in other cases belong to separate processes.

- `pass` means observed delivery with no corresponding warning or denial. Clean
  results may have no response audit event. Delivery alone says nothing about
  which content was inspected or whether it was safe.
- `warn` requires delivery and a matching warning, review or shadow block.
- `block` requires a matching audited denial and a correlated policy error.
  For a blocked result, the originating request already reached the fixture.
- `unsupported` covers unknown methods, ambiguous result shapes, standalone
  error responses and notifications without a correlated response.
- `error` covers malformed framing, bad correlation, missing evidence, crashes,
  disconnects and timeouts (`--timeout` defaults to 15 seconds per session).

The runner supplies individual frames. It cannot supply the original tool
implementation, prior conversation, or arbitrary downstream effects. A client
reading a tool result and a server receiving a tool call are distinct observations.
