# McpVanguard

McpVanguard checks MCP tool calls against your policy before forwarding them to a tool server.

## Start here: label an issue without closing it

Give an agent permission to label an issue while blocking it from closing that issue. Both actions use the same `issue_write` tool. The demo runs locally with a synthetic issue. No account, API key or AI model is needed.

With [Git](https://git-scm.com/downloads) and [uv](https://docs.astral.sh/uv/getting-started/installation/) installed, open a terminal and run these commands. **Already in the repository root?** Skip the first two lines.

```sh
git clone https://github.com/provnai/McpVanguard.git
cd McpVanguard
cd examples/issue-write-demo
uv run --python 3.12 demo.py
```

The first run may download Python and dependencies. **No uv?** Follow the [issue demo instructions for Python 3.12 and pip](examples/issue-write-demo/README.md#run-with-python-and-pip).

**Look for `5/5 verified`.** The label update reaches the handler. Closing the issue is blocked, even when the same call also changes labels. The word “closed” in the issue body and the same state on a different tool both pass.

The gateway logs each decision. The synthetic handler separately records the requests it receives. The demo checks both records. It uses [a custom rule](examples/issue-write-demo/issue.yaml) with McpVanguard 2.2.7 in balanced mode and semantic scoring off. It never connects to GitHub to change an issue.

## How McpVanguard works

McpVanguard applies policy to MCP tool calls routed through it. It normalizes and inspects selected calls and metadata before forwarding them to an upstream MCP server. It can wrap a local stdio server or run as a hosted gateway over SSE and Streamable HTTP.

**Product profiles** — `monitor`, `balanced`, `strict` — let you adopt incrementally: start in monitor mode, review decisions and tune the configuration, then increase enforcement. `strict` is a higher-enforcement profile that needs validation against the actual workflow before live use; it is not a production-readiness guarantee.

Existing MCP servers do not need to be rewritten.

[![Tests](https://github.com/provnai/McpVanguard/actions/workflows/test.yml/badge.svg)](https://github.com/provnai/McpVanguard/actions/workflows/test.yml)
[![CodeQL](https://github.com/provnai/McpVanguard/actions/workflows/codeql.yml/badge.svg)](https://github.com/provnai/McpVanguard/actions/workflows/codeql.yml)
[![Security Audit](https://github.com/provnai/McpVanguard/actions/workflows/security-audit.yml/badge.svg)](https://github.com/provnai/McpVanguard/actions/workflows/security-audit.yml)
[![SBOM](https://github.com/provnai/McpVanguard/actions/workflows/sbom.yml/badge.svg)](https://github.com/provnai/McpVanguard/actions/workflows/sbom.yml)
[![PyPI version](https://img.shields.io/pypi/v/mcp-vanguard.svg?color=blue)](https://pypi.org/project/mcp-vanguard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://python.org)

[Latest McpVanguard release](https://github.com/provnai/McpVanguard/releases/latest) · [Install from PyPI](https://pypi.org/project/mcp-vanguard/)

## Other ways to try McpVanguard

- [Compare two Jira connector releases](examples/jira-upgrade/). Keep edits and refuse deletion requests with two custom rules, using a local HTTP recorder.

- **Check an installation:** run the [optional package smoke check](#optional-package-smoke-check) to test the bundled example separately.
- **Compare routed filesystem behavior:** run the [native-versus-gateway comparison](#try-the-native-versus-gateway-comparison), which uses generated files and a separate probe to observe the upstream process path.
- **Configure a local gateway:** use [the local gateway quickstart](#configure-and-run-a-local-gateway) with an upstream and rules you control.

<a id="start-here-synthetic-smoke-check"></a>

## Optional package smoke check

You can skip this if you only want the issue demo. To check the latest PyPI release, open a terminal **outside the repository** and use a fresh Python 3.11+ virtual environment. After activating it, check that `python --version` reports 3.11 or newer. The `pip show` command records which version you tried.

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force mcpvanguard-smoke | Out-Null
Set-Location mcpvanguard-smoke
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
python -m pip install mcp-vanguard
python -m pip show mcp-vanguard
python -m core.demo_verify
```

macOS or Linux:

```bash
mkdir -p mcpvanguard-smoke
cd mcpvanguard-smoke
python3 -m venv .venv
source .venv/bin/activate
python --version
python -m pip install mcp-vanguard
python -m pip show mcp-vanguard
python -m core.demo_verify
```

This credential-free smoke check makes one benign call and two policy-blocked calls against an in-memory upstream. On success, the JSON output contains `"scope": "synthetic-only"` and two `sessions` with `"passed": true` (one `"guarded": false`, one `"guarded": true`). That confirms only this bundled demo scenario. The blocked responses are canned; it does not touch real files, make network requests, connect an MCP client, or establish general protection. For a real upstream process-path observation using generated files, continue with the native-versus-gateway comparison below. For its scope and limits, see [the evaluation guide](docs/SELF_SERVICE_EVALUATION.md).

## Try the native-versus-gateway comparison

Run a local comparison against the official MCP filesystem server using generated
files. The native run uses the server's read-only input root and writable output
root. The gateway run keeps those same roots and adds per-tool path rules.
It can, for example, block overwriting a file inside the writable output root
while still allowing an append to that report and writes inside a staging
directory. The comparison exercises 16 discovered tools and nine calls per mode.
It observes the separate upstream process path, checks gateway audit decisions,
and verifies the resulting fixture files. It writes no customer or personal data.

Requirements: Python 3.12, Node.js 24, Git, and internet access to install the
Python and npm dependencies. Check that `python --version` reports 3.12 or newer. From a fresh clone:

~~~bash
git clone https://github.com/provnai/McpVanguard.git
cd McpVanguard
python -m venv .venv
~~~

On Windows PowerShell, activate, install, and run:

~~~powershell
.\.venv\Scripts\Activate.ps1
python --version
python -m pip install .
npm ci --prefix scripts/filesystem-evaluation --ignore-scripts --no-audit --no-fund
python scripts/check_filesystem_wheel.py --report comparison.json
~~~

On Linux, use:

~~~bash
source .venv/bin/activate
python --version
python -m pip install .
npm ci --prefix scripts/filesystem-evaluation --ignore-scripts --no-audit --no-fund
python scripts/check_filesystem_wheel.py --report comparison.json
~~~

The comparison prints a concise result; comparison.json contains the
machine-readable evidence. The CI matrix covers Linux and Windows; macOS is not
separately verified. See
[the evaluation guide](docs/SELF_SERVICE_EVALUATION.md) for what the result
means and what it does not prove.

This is a local integration demonstration, not an independent security audit or
a production-readiness claim. Safe Zones inspect configured request arguments;
they are not OS filesystem isolation or network-egress control. The test only
covers the pinned server and synthetic scenario.

## Why Developers Use It

MCP workflows are powerful, but once tools touch files, shells, or networks, guardrails matter.

McpVanguard adds a runtime policy boundary around calls that pass through it so you can:

- keep normal tool traffic flowing
- block routed calls that match configured policy before upstream execution
- inspect and debug policy decisions with audit logs
- adopt incrementally without rewriting existing MCP servers

## What It Does

McpVanguard is for developers and platform teams who want explicit policy enforcement around MCP workflows.

- inspect MCP tool calls routed through the gateway before upstream execution
- block calls matching configured filesystem-path, command, and URL/IP rules in covered arguments
- enforce auth, role, and scope requirements for sensitive tools
- inspect selected tool metadata and apply configured response-size and entropy checks; arbitrary tool-output text is not scanned for prompt injection
- track repeated suspicious behavior over time
- emit structured audit and telemetry signals for routed decisions

The gateway does not add a `readOnlyHint` based on a tool name. Upstream tool hints are metadata, not authorization or proof that a call cannot change state.

### Windows filesystem release-acceptance kit (source only)

The optional [Windows filesystem release-acceptance walkthrough](docs/FILESYSTEM_WALKTHROUGH.md) is a source-only candidate with fixed dependency pins and explicit evidence limits. It is not the quickest first-run path: its default comparison uses a hash-pinned McpVanguard 2.2.4 baseline, and its guide explains the optional 2.2.5 wheel override for the published Windows correction. Use the synthetic package smoke check or the cross-platform generated-file comparison above for the current evaluation paths.

## Use Cases

- protect local desktop or developer-machine MCP servers without rewriting them
- add a hosted gateway in front of shared MCP servers
- compare raw versus guarded behavior for risky tool workflows
- add policy enforcement to high-risk file, shell, and network-access tools

## Configure and run a local gateway

This path installs the source checkout and starts a local stdio gateway around a disposable filesystem fixture. Use the synthetic smoke check above for a package-only check, or the native-versus-gateway comparison for an observed generated-file run.

Requirements: Git, Python 3.11+, Node.js 24, and internet access to install the Python and npm packages. On Windows, `py -3` selects an installed Python 3 runtime; on macOS/Linux, `python3` uses the interpreter on your PATH. Confirm `python --version` reports 3.11 or newer after activation.

If you completed the comparison above, return to that repository root and activate its `.venv`. Otherwise, create a checkout and virtual environment from a fresh clone.

Windows PowerShell:

~~~powershell
git clone https://github.com/provnai/McpVanguard.git
cd McpVanguard
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
~~~

macOS or Linux:

~~~bash
git clone https://github.com/provnai/McpVanguard.git
cd McpVanguard
python3 -m venv .venv
source .venv/bin/activate
python --version
~~~

With the virtual environment active at the repository root, install the checkout and create a separate disposable workspace:

~~~bash
python -m pip install .
mkdir trial
cd trial
mkdir fixture
~~~

Initialize and verify the local rules workspace:

~~~bash
vanguard init
vanguard info
~~~

With `VANGUARD_RULES_DIR` unset, these commands run from `trial`, so `vanguard init` installs the signed vendor rule bundle under `trial/rules/`, creates `trial/rules/safe_zones.yaml`, and writes the `.env` template to `trial/.env` if one does not already exist. If `VANGUARD_RULES_DIR` is set, the rule files go to that configured directory instead. If setup is interrupted, rerun it with the same build. Matching vendor files, valid operator zones and an existing `.env` are preserved. If files conflict, inspect them and initialize a separate fresh workspace. Do not delete operator policy or disable signature verification.

Rule `action` values are case-sensitive: use `BLOCK` or `WARN`. An omitted action defaults to `BLOCK`; unsupported values are rejected when rules load rather than treated as warnings.

The start command below demonstrates gateway launch around a disposable upstream; it does not demonstrate a policy block.

From within `trial`, edit `rules/safe_zones.yaml` with the actual upstream tool names and permitted roots before relying on path checks. Safe Zones inspect request arguments and do not confine the upstream process. For a custom rules directory, pass the same absolute `--rules-dir` to `init`, `info` and `start`, or export `VANGUARD_RULES_DIR`, then confirm the printed directory and Safe Zone count. The generated `.env` is a template and may not be loaded by the installed CLI. Audit mode may forward calls. Review the [filesystem profile](docs/SAFE_ZONES.md#official-filesystem-server-example) and set `VANGUARD_MODE=enforce` explicitly for a disposable enforcement trial.

Optional deployment extras for published installations:

```bash
# Multi-instance L3 behavioral state
pip install "mcp-vanguard[redis]"

# RE2-backed deterministic regex matching where the wheel is available
pip install "mcp-vanguard[re2]"

# Hosted/full deployment extras
pip install "mcp-vanguard[full]"
```

The following command wraps a local stdio MCP server with Node 24. It uses the
disposable `fixture` created above; keep rules, logs and credentials outside it.
See the [profile and session budget](docs/SAFE_ZONES.md#official-filesystem-server-example)
before discovery.

**Strict requires a reachable semantic backend for tool calls by default.**
Start Ollama with the `phi4-mini` model available at `http://localhost:11434`
or [configure another backend](#semantic-backend-options). If scoring fails,
strict enforcement returns a JSON-RPC error with rule `SEM-FAIL-CLOSED`,
even for a benign tool call. Discovery can still succeed.

```bash
# Balanced profile (default OSS/developer behavior)
vanguard start --profile balanced --server "npx -y @modelcontextprotocol/server-filesystem@2.4.3 fixture"

# Strict profile (higher enforcement; validate against the workflow before live use)
vanguard start --profile strict --server "npx -y @modelcontextprotocol/server-filesystem@2.4.3 fixture"
```

Run as a hosted gateway:

```bash
export VANGUARD_API_KEY="replace-with-a-long-random-secret"
export VANGUARD_API_KEY_SCOPES="scope:io"
vanguard sse --profile balanced --server "npx -y @modelcontextprotocol/server-filesystem@2.4.3 fixture"
```

With API-key authentication, `VANGUARD_API_KEY_SCOPES` grants the listed scopes to every caller holding the shared key. `scope:io` enables the recognized filesystem tools and covers both reads and writes. Leave it unset to deny calls that require a tool scope. OAuth/JWKS callers use scopes from their verified bearer token. For custom tools, configure `VANGUARD_TOOL_SCOPE_MAP_JSON`; unknown tool names remain unclassified unless `VANGUARD_UNMAPPED_TOOL_SCOPE` is set. API-key scopes cannot authorize the operator management plane.

For public/non-loopback hosted deployments, `strict` profile refuses to start unless transport auth is configured with a long random `VANGUARD_API_KEY` or OAuth/JWKS settings. `balanced` remains suitable for demos and staged rollouts, but will warn loudly when exposed without auth.

Hosted deployments can also enable opt-in per-session budgets for tool-call rate, risky decisions, and repeated blocked attempts. These act as circuit breakers around the layered policy path without changing defaults for local OSS use.

If you operate a hosted template or shared gateway, set `VANGUARD_ALLOWED_SERVER_COMMANDS` to restrict which upstream MCP server executables McpVanguard may spawn.

For private-network MCP servers reached through Anthropic MCP tunnels, the recommended placement is tunnel -> McpVanguard -> private MCP server. Tunnels reduce network exposure. McpVanguard applies configured policy to MCP calls routed through it before forwarding them to the private server; it does not provide OS isolation or network-egress enforcement.

McpVanguard provides a documented MCP 2026-07-28 compatibility baseline in the `2.2.x` line. The baseline includes an opt-in stateless transport profile, additive `Mcp-Method` / `Mcp-Name` consistency checks, and explicit `_meta` inspection coverage. It is not a claim of full Tasks, MCP Apps, subscriptions, MRTR, or final-spec conformance. See [docs/MCP_2026_07_28_RC_COMPATIBILITY.md](docs/MCP_2026_07_28_RC_COMPATIBILITY.md).

Deploy on Railway:

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/deploy/mcpvanguard?referralCode=4AXmAG&utm_medium=integration&utm_source=template&utm_campaign=generic)

Need a complete deployment walkthrough? See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), [docs/railway-deployment-guide.md](docs/railway-deployment-guide.md), and [docs/ANTHROPIC_MCP_TUNNELS.md](docs/ANTHROPIC_MCP_TUNNELS.md).

## Additional local tools

After initializing the workspace, these optional commands can update Claude Desktop, open the local dashboard, or run compliance checks:

~~~bash
vanguard configure-claude
vanguard ui --port 4040
vanguard audit-compliance
~~~

## How It Works

McpVanguard uses five core inspection layers, `L0` through `L3` plus `L1.5`, with auth policy and a final policy composer around them. MCP tool calls routed through McpVanguard are inspected before they reach the upstream MCP server.

| Layer | Purpose | Notes |
|---|---|---|
| **L0 - Preflight** | Normalize and annotate (URL decode, NFKC, strip zero-width, size/depth gates) | Always on |
| **Auth** | OAuth scope enforcement and destructive-tool policy | Role-aware |
| **L1 - Rules** | Deterministic blocking using signatures, recursive argument inspection, and safe boundaries | Fast path |
| **L1.5 - Camouflage** | Detect trust-signal camouflage and scorer manipulation | Profile-sensitive |
| **L2 - Semantic** | Optional intent scoring (can escalate/block, cannot downgrade deterministic blocks) | Async |
| **L3 - Behavioral** | Session and sequence-aware anomaly checks | Stateful |
| **Policy Composer** | Final verdict: ALLOW / WARN / REVIEW / SHADOW-BLOCK / BLOCK | Explainable |

The five core inspection layers are `L0`, `L1`, `L1.5`, `L2`, and `L3`. Auth policy and the final policy composer sit around that core path.

When an agent-originated tool call is blocked, the agent receives a JSON-RPC policy error and the upstream server does not receive that call. In the `legacy_stateful` profile, a blocked server-originated request is answered to its upstream server and is not forwarded to the client. Standalone server-originated requests are unsupported in the `mcp_2026_07_28_stateless` profile and close the proxy pump. See [the server-request policy and limits](docs/SERVER_REQUEST_POLICY.md). The audit log records the primary reason and supporting findings.

Safe Zones apply deterministic path checks to recognized standard and common custom path-like arguments recursively. They are request-level controls, not a substitute for OS sandboxing or container isolation, and do not bind the filesystem operation the upstream server performs later. Tune rules/safe_zones.yaml for the actual tool schemas and directories. See [docs/SAFE_ZONES.md](docs/SAFE_ZONES.md).

For operator triage, JSON audit logs include SIEM-friendly decision fields and structured `policy_explanation` data with the primary layer, rule family, profile effect, upstream-call status, and tuning hint. See [docs/BLOCK_DECISIONS.md](docs/BLOCK_DECISIONS.md).

## Deployment Model

McpVanguard is best understood as a security gateway for MCP workflows.

- **Local-first mode**: wraps stdio MCP servers on a developer machine
- **Gateway mode**: exposes hardened SSE and Streamable HTTP endpoints for hosted or shared deployments

Typical path:

```text
AI Agent -> McpVanguard -> MCP Server -> Tools / Files / External Systems
```

## Current Capabilities

- hardened SSE and Streamable HTTP transport paths with request rate, concurrency, session-binding, and session-count controls
- selected metadata-pattern inspection on `initialize` and `tools/list`
- JWT, JWKS, issuer, audience, claim, and scope checks for bearer-auth deployments
- server integrity and capability drift verification
- cross-server isolation and `server_id` traceability
- signed-manifest, provenance, detached signature, and Sigstore-backed trust verification
- benchmark and taxonomy tooling for measurable coverage
- optional `receipt_v1` JSONL emission for offline-verifiable runtime evidence with `mcp-receipt` after export/signing

### Metadata and scorer limits

McpVanguard 2.2.7 associates replies with outstanding requests by ID and type.
It checks selected text patterns in tool metadata, including explicit disclosure
directives and concealed collection of sensitive files for output. These checks
can flag quoted instructions and miss unfamiliar wording. They do not inspect
arbitrary tool output or prove that a tool behaves as described.

When semantic scoring is enabled, the provider must supply a finite numeric
score from 0 to 1. Invalid scores follow the configured provider failure policy.
With fail-closed enabled, scoring failure blocks the call. With fail-closed
disabled, deterministic policy still applies.

## Benchmarks

McpVanguard includes packaged benchmark corpora for adversarial and benign MCP traffic. Use them to compare profiles before deployment:

```bash
vanguard benchmark-run --profile monitor
vanguard benchmark-run --profile balanced
vanguard benchmark-run --profile strict
vanguard benchmark-profiles
vanguard benchmark-baselines
```

The benchmark results are a release and tuning signal, not a promise of universal detection or zero false positives. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for interpretation guidance and the recommended release gate.

For the public research note behind the layered design, see [Why MCP Security Needs Layered Runtime Enforcement](docs/RESEARCH_LAYERED_MCP_ENFORCEMENT.md).

## Authentication Modes

McpVanguard is local-first and supports stronger hosted-gateway controls when needed.

- **stdio mode**: no network auth required
- **SSE / Streamable HTTP mode**: supports `VANGUARD_API_KEY` and optional shared-key tool scopes via `VANGUARD_API_KEY_SCOPES`
- **Bearer / JWT mode**: supports verified JWT/JWKS validation, issuer/audience/claim/scope checks, and auth-aware policy on the hosted gateway path
- **Strict hosted mode**: refuses public binds without transport auth, sets bearer-claim mismatch handling to `block`, and requires `Origin` when an allowlist is configured

## Management Plane

Native `vanguard_*` management tools are disabled by default. If you enable them, also choose an explicit management-plane mode:

- `disabled`: no native management tools are exposed
- `same_session_dev`: local/dev only; read and mutating tools share the governed MCP session and startup prints a warning
- `operator_only`: read-only tools may be visible, but mutating tools require an admin role or `vanguard:admin` / `scope:admin` scope

For production, keep mutating management out of normal governed agent sessions unless the caller is an authenticated operator. Management actions are audited and denied/mutating attempts are risk-visible.

## Semantic Backend Options

The optional Layer 2 semantic scorer supports multiple backends. The first configured backend wins.

| Backend | Env Vars | Notes |
|---|---|---|
| **Universal Custom** | `VANGUARD_SEMANTIC_CUSTOM_KEY`, related custom vars | Fast inference providers such as Groq or DeepSeek |
| **OpenAI** | `VANGUARD_OPENAI_API_KEY` | Default model: `gpt-4o-mini` |
| **MiniMax** | `VANGUARD_MINIMAX_API_KEY` | OpenAI-compatible API |
| **Ollama** | `VANGUARD_OLLAMA_URL` | Local execution, no API key required |

When a remote custom, OpenAI, or MiniMax provider is selected, the normalized tool-call request and security annotations—including argument values—are sent to that provider. Use Ollama or a private/local endpoint if those values must remain inside your environment.

For a more detailed local/offline setup guide, see [docs/LOCAL_SEMANTIC_MODE.md](docs/LOCAL_SEMANTIC_MODE.md).

## Integrity and Trust

McpVanguard includes:

- signed upstream server manifests
- capability baselines and drift checks
- provenance verification hooks
- detached artifact-signature verification
- Sigstore bundle verification with identity and issuer constraints

This should be described as server integrity, baseline verification, and trust verification, not as a full SBOM platform.

## Project Status

- `2.2.x` is the current runtime hardening and MCP 2026-07-28 compatibility-baseline line
- layered enforcement path (`L0 -> L1 -> L1.5 -> L2 -> L3 -> Policy Composer`) is implemented and covered by local and CI verification
- product profiles (`monitor` / `balanced` / `strict`) are the supported deployment modes for this release line
- broader research-only features (GPU attestation, hardware-rooted provenance, zero-FP claims) are intentionally outside the core OSS release scope

See [CHANGELOG.md](CHANGELOG.md) for the release history and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for deployment details.

## Privacy

McpVanguard focuses on local inspection and gateway enforcement. See [PRIVACY.md](PRIVACY.md) for current privacy and data-handling details.

## Support

- Issues: [github.com/provnai/McpVanguard/issues](https://github.com/provnai/McpVanguard/issues)
- Contact: [contact@provnai.com](mailto:contact@provnai.com)
- Security: see [SECURITY.md](SECURITY.md)

## FAQ

**Does this replace my MCP server?**  
No. McpVanguard sits in front of your existing MCP server and enforces policy before calls reach it.

**Do I need to rewrite tools or agent code?**  
Usually no. Most setups start by routing one workflow through McpVanguard.

**Is this only for hosted setups?**  
No. It supports local-first stdio wrapping and hosted gateway modes.

## License

MIT License - see [LICENSE](LICENSE).

Built by [Provnai](https://provnai.com).
