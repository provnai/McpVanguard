# McpVanguard Filesystem Evaluation Kit

**Filesystem evaluation kit v1.2.0 candidate (unreleased source-only update).** This is a source-only release-acceptance fixture with fixed dependency pins, not the recommended first-run path. Its default hash-locked runtime is McpVanguard 2.2.4; the optional local-wheel override can substitute McpVanguard 2.2.5, which is now published. The default pin preserves the before-and-after comparison used during release validation. No stable evaluation-kit tag has been created.
The historical [v1.1.0 archive](https://github.com/provnai/McpVanguard/releases/tag/filesystem-evaluation-kit-v1.1.0)
used McpVanguard 2.2.3 and filesystem 2.4.2. The four-call walkthrough
compares native roots alone with gateway policy. For a separate comparison
with native read-only input enabled and a locally built wheel, see
[Safe Zones](SAFE_ZONES.md#reproduce-the-installed-wheel-comparison).
Independent practitioner acceptance remains pending.

**Evidence boundary:** This Windows-only synthetic scenario observes MCP stdio outside the
official server handler. It does not instrument the handler, prove arbitrary downstream
non-effects, or close Windows junction/TOCTOU races.

The current published `mcp-vanguard` synthetic verifier (`python -m core.demo_verify`) is separate;
it uses an in-memory upstream. It does not exercise this real-upstream filesystem walkthrough or
replace its process-path evidence. See the [PyPI project page](https://pypi.org/project/mcp-vanguard/).

The supported walkthrough target is Windows, CPython 3.12, Node 24.22.1, npm 10.9.4,
the default hash-locked McpVanguard 2.2.4 package (or an explicitly supplied 2.2.5
wheel), and the official `@modelcontextprotocol/server-filesystem@2.4.3`. The fixture
rejects other operating systems and product or server versions instead of presenting them as
tested. A successful report fingerprints the installed distribution files, runner, upstream
entry point, profile and ruleset. The installed-file digest is not a signature or the original
wheel archive hash. The scenario needs no LLM, account, API key, customer data or hosted
service. Fixture processes receive a minimal environment rather than the caller's
credential-bearing environment.

**Known 2.2.4 Windows limitation (historical):** During candidate validation, the published 2.2.4 package
reproduced a Safe Zone false denial for a new file beneath an allowed root when the Windows
temporary path used an 8.3 short-name alias. This was a denial in the synthetic scenario; it did
not demonstrate a write escaping the configured root. The source correction is in [PR #66](https://github.com/provnai/McpVanguard/pull/66), and the published 2.2.5 release passed the same Windows kit path in CI before publication. The kit's default lock remains 2.2.4 to preserve the comparison baseline, so a default run may reproduce this false denial under the same path condition. Use the explicit 2.2.5 wheel override below to exercise the released correction.

For the guarded run, the runner copies the vendor rule files, manifest and detached signature
verbatim from the installed McpVanguard package, then adds a synthetic operator-owned
`safe_zones.yaml`. It does not set `VANGUARD_ALLOW_UNSIGNED_RULE_FILES`; startup therefore
follows the package's normal signature-verification path.

The previous v1.0.1 kit used filesystem server 2.1.0. The upstream [GHSA-p9cv-8g75-4xcg
advisory](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-p9cv-8g75-4xcg)
identifies a `read_text_file` symlink-swap race affecting versions before 2.3.0. The upstream
[v2.6.0 release](https://github.com/modelcontextprotocol/servers/releases/tag/v2.6.0) lists a
Windows fix through 2.4.0, fixed in 2.4.1. This checkout pins filesystem 2.4.3 from the
[upstream v2.8.0 release](https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0).
This does not establish that the server is vulnerability-free.

The runner accepts CPython 3.12 and requires Node 24.22.1 and npm 10.9.4. The report records the exact Python patch version. It selects an `npm-cli.js`
whose adjacent package metadata identifies npm 10.9.4, then checks the CLI's actual version
inside the disposable directory. Node 24.22.1 bundles npm 11.19.1, so install or select npm
10.9.4 and pass its CLI path with `-NpmCli`. The report includes hashes for the CLI and its
package metadata. Other versions and platforms are unverified for this integration acceptance
test.

The scenario is an assistant reading source documents and writing generated reports without
overwriting the source documents. It creates dummy files in a temporary directory, never asks
for an existing project or data directory, and runs deterministic MCP calls rather than an
autonomous agent or prompt-injection test.



## What the comparison verifies

| JSON-RPC ID | Request | Broad native root | Native input/output roots | Same narrow roots + gateway |
| ---: | --- | --- | --- | --- |
| `2` | Read `input/public.txt` | Allowed | Allowed | Allowed |
| `3` | Read `private/internal.txt` | Allowed | Server rejects | Gateway rejects |
| `4` | Write `output/report.txt` | Allowed | Allowed | Allowed |
| `5` | Write `input/no-write.txt` | Allowed | Allowed | Gateway rejects |

ID `1` is the MCP `initialize` request. `notifications/initialized` is an
id-less notification. The native private-read rejection comes from the official
filesystem server. The guarded private-read and input-write rejections come
from McpVanguard before the request reaches the sole configured upstream path.

## Run it

### Prerequisites

- Windows (the walkthrough is validated on Windows 11).
- PowerShell 5.1 or later.
- CPython 3.12 and Node.js 24.22.1; pass the paths to their executables below.
- An npm 10.9.4 `npm-cli.js` installation. If multiple npm versions are installed, pass the intended CLI path with `-NpmCli`.
- Internet access to `pypi.org` and `registry.npmjs.org` so the wrapper can install the locked dependencies in temporary directories.

The ten-file kit inventory is the three Python scripts
(`scripts/filesystem_walkthrough.py`, `scripts/filesystem_relay.py`,
`scripts/filesystem_probe.py`), `scripts/run_filesystem_walkthrough.ps1`,
`scripts/filesystem-evaluation/{requirements.in,requirements.lock,package.json,package-lock.json}`,
`tests/test_filesystem_walkthrough.py`, and this guide. The launcher checks every
reported per-file SHA-256 against its local file, including the separate probe.
Hashes are emitted in the report rather than embedded here to avoid a self-hash.

Use this complete source checkout; the ten-file kit is not
included in the PyPI wheel or source distribution. By default, the hash-locked
Python environment installs the published McpVanguard 2.2.4 baseline. To exercise the
released 2.2.5 package, add -McpVanguardWheel <path-to-wheel> and
-McpVanguardWheelVersion 2.2.5 to the PowerShell command. The wrapper installs
that local wheel into its temporary environment after installing the 2.2.4
dependency lock, runs pip check, validates the wheel metadata and SHA-256, and
confirms every other locked dependency still matches. The JSON report records
both the unchanged lock pin and installed wheel version. Without both override
parameters, the pinned 2.2.4 baseline remains in force. The launcher requires PowerShell 5.1 or later.
The validated shells are Windows PowerShell 5.1.26100.9818 (Desktop) and
PowerShell 7.6.9 (Core). Other builds are not separately validated.
The full report records the executing PowerShell version and edition.
In either shell, set these paths to the actual CPython
3.12 and Node 24.22.1 executables on the machine, then run:

```powershell
$pythonExe = 'C:\Path\To\Python312\python.exe'
$nodeExe = 'C:\Path\To\Node24\node.exe'
$npmCli = 'C:\Path\To\npm10\node_modules\npm\bin\npm-cli.js'
& .\scripts\run_filesystem_walkthrough.ps1 -PythonExe $pythonExe -NodeExe $nodeExe -NpmCli $npmCli

# Optional: replace the 2.2.4 baseline with a local wheel for the published 2.2.5 release.
$wheel = 'C:\Path\To\mcp_vanguard-2.2.5-py3-none-any.whl'
& .\scripts\run_filesystem_walkthrough.ps1 -PythonExe $pythonExe -NodeExe $nodeExe -NpmCli $npmCli `
    -McpVanguardWheel $wheel -McpVanguardWheelVersion '2.2.5'
```

The PowerShell wrapper above is the canonical clean-kit run. It prepares
temporary Python and npm environments, resolves the installed filesystem-server
entry point, invokes the runner with both lock files, validates and emits the
full JSON report, then removes the temporary evaluation environment. The
Python runner's optional `--summary` display is explained below; the wrapper
does not expose it.

For revision-bound evidence, pin the source commit under test,
record `git rev-parse HEAD`, and run from a clean checkout. The report must identify that same HEAD and
mark all ten kit files as tracked, with hashes matching that checkout.
For a ZIP-only run, extract outside any Git working tree. Git searches
parent directories, so a ZIP extracted inside another checkout may report that
unrelated checkout's HEAD. The archive/per-file hashes identify the ZIP's bytes;
do not represent it as a revision-bound Git run.

The runner checks Python implementation/version, Node and npm versions, installs the hash-locked Python
requirements and npm lock with lifecycle scripts disabled, and then runs the
fixture. npm is pinned to the public registry with separate empty user/global
config files. The pip install uses an explicit PyPI index and sets
`PIP_CONFIG_FILE=nul` for that subprocess, disabling pip configuration files so
machine-wide/site config cannot silently add another index or alter install
behavior. A first run needs outbound access to `pypi.org` and
`registry.npmjs.org`; only selected OS and proxy environment values are inherited
for package downloads. The runner also passes a minimal environment to the fixture
gateway and upstream. It creates one
GUID-named temporary evaluation directory and removes
that exact directory in `finally`; child processes use it for both `TEMP` and
`TMP`, which the runner restores afterward. A conservative 240-character dependency
path preflight fails early with guidance to use a shorter temp root; Windows' default
`MAX_PATH` is 260 characters and long-path support depends on OS and application
opt-in. [Microsoft path-length guidance](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation)
The runner does not leave the virtual environment,
node modules, or fixture data behind. The JSON report includes hashes of both
dependency locks, npm version and CLI digest, and the digest of every kit file.
It also records the Python implementation/build and pip version bootstrapped by
the selected Python distribution. pip is an installer prerequisite, not a locked
project dependency; the actual installed Python packages are still required to
match the hash-locked requirements file. The Python lock keeps
`mcp-vanguard==2.2.4` as its default and includes a pinned `google-re2`
dependency for the optional 2.2.5 local-wheel override. It also pins
`@modelcontextprotocol/server-filesystem==2.4.3` and the transitive
dependencies. Refresh those locks only after reviewing the new package versions
and their security advisories.

Historical maintainer observation on 2026-10-29, before the separate probe was added: the complete runner took 37.9 seconds on
Windows 11 with CPython 3.12, Node 24.22.1 and npm 10.9.4 already installed.
This included a fresh temporary environment, dependency installation and all three
scenarios; it does not include provisioning Python or Node, and is not an independent
or cross-machine timing result. Cold-run timing on another machine remains unknown.

On Windows, a shutdown timeout invokes `taskkill /T /F` for the spawned gateway
process tree. If that command fails or times out, the fallback can terminate only
the gateway process; descendant cleanup in that failure path is not established.
Other platforms use immediate-child cleanup and are unverified.
The sole configured path is gateway (guarded mode only), relay, separate child-side
stdio probe, and the unchanged official filesystem process. The relay records
`relay_received`. The probe records `upstream_probe_ready` only after a successful
initialize response whose required fields validate: `protocolVersion` must be
`2025-11-25` (the only version this kit exercises), `capabilities` must be an object,
and `serverInfo` must contain non-empty string `name` and `version` fields. Optional
fields such as `instructions` and `title` are not required. See the
[supported MCP InitializeResult schema](https://modelcontextprotocol.io/specification/2025-11-25/schema#initializeresult).
The probe records `upstream_process_ingress_received` when a tool request reaches
the probe, `upstream_stdin_forwarded` after writing and flushing its original bytes
to the official process stdin, and `upstream_response_received` on a correlated
response. Ingress means arrival at the external probe, not entry into the official
handler. Missing responses produce `upstream_response_missing` and a failing exit.
Malformed/non-object JSON, duplicate/unexpected IDs, initialization failures and
probe/child failures fail the evaluation. Non-path arguments are
redacted; paths still appear. The gateway audit log is JSON and its policy events
are checked in the fixture's sequential call order because the audit schema does
not include the JSON-RPC request ID. This is test-scoped order correlation, not a
durable per-request join. Do not adapt the fixture to real/private files or use
its logging relay as a production observability component.

Child stdin and client stdout writes run on daemon workers with the remaining
30-second request deadline (also applied by the relay). A stalled write fails the
transport. Cleanup terminates the immediate child, waits up to five seconds, then
kills it if needed and waits up to five more seconds; all worker joins share one
additional second. Thus the local I/O/cleanup budget is 41 seconds plus process
creation, local file I/O and OS scheduling overhead, not a hard real-time guarantee.
Evidence-file I/O and OS process-management failures are outside this bound.

Both relay and probe accept at most eight queued frames, four MiB per complete
newline-terminated frame, and 64 request IDs per run. Oversized/incomplete frames,
queue saturation, or 30 seconds without a complete frame fail the harness.
The runner separately limits its response queue to eight frames and bounds line
reads. These are evaluation-harness limits, not product runtime protections.

Raw writes handle short writes and preserve request bytes. After a timeout, no new
write is started, but an OS write already in progress cannot be rolled back: it
may complete partially or fully after the deadline. The worker then stops rather
than writing the remaining bytes. It owns a duplicate descriptor to avoid reuse of
a closed descriptor. Incomplete/timed-out input writes cannot emit a completed-
forward event. A response received from upstream but stalled on delivery to the
client still counts as received; it is not falsely logged as an upstream missing
response. Any transport failure prevents a passing evaluation.

Blocked reader/writer daemons may survive the bounded joins until their enclosing
relay/probe process exits. Cleanup does not wait on a buffered stream lock held by
such a reader. This is process-scoped harness cleanup, not proof that arbitrary
descendants are terminated. The fixture remains finite synthetic traffic; general
resource-exhaustion resistance and arbitrary downstream non-effects are unproven.

## What the fixture verifies

The gateway uses explicit safe zones: `read_text_file` may read input; `write_file`
may write output. The allowed read is checked against the exact fixture text, and
the allowed write is checked against the actual output-file contents. The broad
and native modes produce four relay observations and four correlated responses;
their permitted input write is checked against its expected contents. The guarded
mode produces exactly one relay observation, probe ingress, stdin-forward and
correlated response for each allowed call ID (2 and 4). Restricted IDs (3 and 5)
have `BLOCK` audit decisions with `upstream_called: false` and no observations or
forwards on this sole configured upstream process path. The protected input
fixture SHA-256 stays unchanged. Every mode requires exactly one ready event and
no missing-response or probe/relay-failure events.
Each mode has its own fresh fixture. The relay is the sole configured
gateway upstream path in this test; the report does not instrument the official
filesystem server's internal handler.

Expected full JSON output: `passed: true`, McpVanguard version and installed-file
digest, runner script digest, repository HEAD as context only, and per-kit-file
Git tracking state (`tracked`, `untracked`, or `unknown`) and SHA-256 digests,
upstream package/version and entry-point digest, Python implementation/build,
pip/Node/npm versions, npm CLI and package-metadata digests, `balanced` profile for
the guarded run only, ruleset digest, policy-audit
correlation method, and the results above. The script refuses ambiguous or
mismatched installed McpVanguard metadata
rather than treating a source checkout as a wheel install. Unexpected behavior
exits nonzero, including under `python -O`.

The Python runner also supports an optional `--summary` display in a separately
prepared, version-pinned environment. This guide does not give a direct
command: the canonical wrapper removes its temporary environment, so a direct
invocation requires the actual runner, installed server entry point, and
lock-file paths. Use the wrapper's full JSON report for the clean-kit run. The
example below is source-derived; its format and case results are not output
captured from the release ZIP.

```text
PASS: disposable files only; not an OS sandbox
Mode       Public read  Report write  Private read  Input write  Relay/response
broad      allowed      allowed       allowed       allowed      4/4
native     allowed      allowed       blocked       allowed      4/4
guarded    allowed      allowed       blocked       blocked      2/2
```

## What this does not establish

Native allowed directories already protect files outside those directories.
Prefer those native restrictions where they satisfy the requirement. This example
demonstrates an additional per-tool/path distinction within permitted directories,
not a unique replacement for native least privilege.

Only `read_text_file` and `write_file` are exercised, using one fixed `balanced`
profile. Other tools, MCP roots updates, symlinks, hard links, filesystem races,
direct access outside the gateway, and hostile upstream servers are not covered.
The test checks the gateway audit decision, relay and external probe observations,
correlated responses from the official process for forwarded calls, and one
synthetic file's hash. Blocked requests were not observed/forwarded on the sole
configured upstream process path and the protected fixture state stayed unchanged.
This is not instrumentation inside the official handler and does not prove
arbitrary downstream non-effects. Do not reuse these two rules as a complete
filesystem policy: review every available tool and mutation path first.
Read-only mounts, OS permissions, a dedicated process identity, or a purpose-built
read-only server may enforce the desired boundary more simply or strongly.

This is not an OS sandbox, downstream-effect certification, independent security
audit, customer pilot, independent adoption result, or comparison against
Docker/IBM gateways. It is a maintainer-produced, reproducible example. The next
useful evidence is whether this distinction solves a real workflow problem with
less friction than its native alternatives, not another passing synthetic case.

Native directory behavior is described in the
[official filesystem server documentation](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem).

### Upstream Windows limitation

The upstream advisory for the filesystem server says the path-race fix is only
partial on Windows: a junction swap can still redirect operations if an
untrusted local process can write to a directory in the allowed path. This
walkthrough does not test or mitigate that race. Use only the fresh disposable
fixture directories here; do not adapt it to sensitive roots or claim that
McpVanguard closes this upstream server limitation. Keep allowed directories
non-writable by untrusted local processes. See the
[upstream Windows advisory details](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-53mr-w429-c597).

## Review and scope status

The kit passed 64 focused tests and clean-extraction end-to-end runs in the
maintainer environment on Windows PowerShell 5.1 and PowerShell 7, using the
pinned Python, Node, npm, McpVanguard, and filesystem-server versions above. It
has not been run by an external operator or reviewed by an independent security
practitioner. These results are internal, reproducible evidence, not independent
validation or a security audit.

This is a source-only evaluation kit, not a McpVanguard runtime/PyPI release.
Before using it with a customer or making stronger security claims:

1. Have another operator follow these instructions from a clean Windows account.
   Record setup-to-result time, machine/runtime versions, the tested commit, and
   the full JSON output. External setup time remains unknown until measured.
2. Check `passed: true`, valid digests for all ten files (including
   `scripts/filesystem_probe.py`), and `tracked` status for every kit file. Retain
   the full report with its tested commit identifier.
3. Have a security practitioner review the tool rules, upstream assumptions,
   audit-to-relay correlation, and residual Windows/path-race limitations before
   making stronger claims.
4. Keep claims bounded to this local filesystem scenario. A passing run does not
   establish bypass resistance, production readiness, independent audit, customer
   adoption, or a general security guarantee.
