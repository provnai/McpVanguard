# Try McpVanguard without customer data

## Start here: synthetic package smoke check

Install the current PyPI release in a fresh Python 3.11+ virtual environment, outside the McpVanguard source checkout. The commands select an installed Python 3 runtime (`py -3` on Windows and `python3` on macOS/Linux); after activation, check that `python --version` reports 3.11 or newer. The `pip show` command records the exact package version you tried.

Windows PowerShell:

~~~powershell
New-Item -ItemType Directory -Force mcpvanguard-smoke | Out-Null
Set-Location mcpvanguard-smoke
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
python -m pip install mcp-vanguard
python -m pip show mcp-vanguard
python -m core.demo_verify
~~~

macOS or Linux:

~~~bash
mkdir -p mcpvanguard-smoke
cd mcpvanguard-smoke
python3 -m venv .venv
source .venv/bin/activate
python --version
python -m pip install mcp-vanguard
python -m pip show mcp-vanguard
python -m core.demo_verify
~~~

This credential-free smoke check makes one benign call and two canned policy-blocked calls against an in-memory upstream. A successful run prints JSON with top-level `"scope": "synthetic-only"` and two `sessions`, each reporting `"passed": true` (one `"guarded": false`, one `"guarded": true`). This confirms only this bundled demo scenario. It performs no real filesystem operation, outbound network request, or connection to an MCP client or external server. It is a quick package check, not independent validation or proof of general protection. For process-path evidence with a local synthetic filesystem fixture, continue with the optional comparison below.

### Read the per-call evidence

Builds with `sessions[].observations` show the gateway decision beside the
demo handler's own record. PyPI 2.2.6 prints only the client replies under
`calls`. To try the new output before release, install this checkout with
`python -m pip install .` and run `python -m core.demo_verify` outside it.

| Case | ID | Guarded action | Rule | Guarded handler received |
|---|---|---|---|---|
| Safe read | 3 | ALLOW | none | yes |
| Traversal | 4 | BLOCK | VANGUARD-SAFEZONE-001 | no |
| Network | 5 | BLOCK | NET-006 | no |

The raw handler receives all three calls. Its policy fields are null because
the raw session runs directly. In the guarded session, `forwarding_allowed`
comes from the policy explanation. The verifier sends one call at a time and
matches audit entries in order. It checks `handler_received` using request
IDs and tool names emitted by the in-memory handler on stderr during this
check. A missing, extra or mismatched receipt fails verification. Receipt
shows entry into this handler only.

## Optional deeper evaluation: native versus gateway filesystem comparison

This source-checkout demonstration runs the official
@modelcontextprotocol/server-filesystem 2.4.3 against generated files. It
compares:

- the server with a read-only input directory and writable output directory;
- the same native directory settings with McpVanguard's configured per-tool
  path policy in front.

The run discovers 16 tools and exercises nine calls in each mode. A separate
stdio probe observes the configured upstream process boundary. The checker
compares those observations with the gateway audit decisions and the final
contents of the temporary fixture files.

Requirements: CPython 3.12, Node.js 24, Git, and internet access to install
project dependencies from PyPI and npm. From a fresh checkout:

~~~bash
git clone https://github.com/provnai/McpVanguard.git
cd McpVanguard
python -m venv .venv
~~~

On Windows PowerShell, activate the environment and run:

~~~powershell
.\.venv\Scripts\Activate.ps1
python -m pip install .
npm ci --prefix scripts/filesystem-evaluation --ignore-scripts --no-audit --no-fund
python scripts/check_filesystem_wheel.py --report comparison.json
~~~

On Linux, use:

~~~bash
source .venv/bin/activate
python -m pip install .
npm ci --prefix scripts/filesystem-evaluation --ignore-scripts --no-audit --no-fund
python scripts/check_filesystem_wheel.py --report comparison.json
~~~

The CI matrix covers Linux and Windows; macOS is not separately verified. The
report contains the product version, installed
file digest, upstream server version, tool inventory, call IDs observed at the
upstream boundary, gateway decisions, synthetic file results, and explicit
scope limits. It omits temporary absolute paths and call argument contents.

The useful distinction is per-tool policy within the same native roots.
For this fixture, the native server permits operations under its writable output
root, while gateway Safe Zones can narrow what each tool may do there:

| Synthetic operation | Native server | Same roots with gateway policy |
| --- | --- | --- |
| Read a file under the input root | Allowed | Allowed |
| Write to the read-only input root | Rejected by the upstream server | Blocked before the upstream call |
| Overwrite the report in the writable output root | Allowed | Blocked by the `write_file` rule |
| Append to the report in the writable output root | Allowed | Allowed |
| Read input and output files in one `read_multiple_files` call | Allowed | Blocked by the input-only rule |
| Write in the staging directory | Allowed | Allowed |

The input write is denied in both runs, so it is not an extra gateway-only
guarantee. Keep native read-only roots enabled; they provide the stronger
filesystem boundary for input files.

The result is a reproducible maintainer integration check, not customer
adoption, independent validation, a general security guarantee, or proof of
arbitrary downstream effects. The probe observes the sole configured upstream
stdio path outside the official server handler. Safe Zones remain
request-level checks; they do not provide OS isolation, resolve filesystem
races, or control network egress. Read
[the detailed Safe Zones limits](SAFE_ZONES.md) before adapting the policy.

## Synthetic smoke-check scope

The smoke-check instructions are at the top of this guide. Keep the package version from `pip show` with any result you share; this in-memory run is separate from the optional native-versus-gateway filesystem comparison.

## Other local diagnostics

~~~bash
vanguard benchmark-run --json-output
vanguard benchmark-profiles --json-output
vanguard benchmark-baselines --json-output
vanguard gpu-harden --json-output
vanguard gpu-thresholds --json-output
~~~

These commands evaluate bundled, curated corpora. They do not inspect your
server or certify your workflow. The GPU-named commands evaluate synthetic
hardening and threshold cases; they do not demonstrate GPU acceleration or
hardware attestation. Diagnostics may appear on stderr; stdout is the
machine-readable report.

## Evaluating your own workflow

Use a disposable upstream with synthetic data. Start by observing benign calls
in monitor mode, then configure explicit tool/path policy and test balanced
enforcement. Monitor mode forwards calls and is not containment: do not run
harmful cases against customer systems, credentials, payments, or real targets.

Confirm ordinary work still succeeds, inspect the reason for each blocked call,
and independently instrument the upstream before claiming a rejected request
never reached it. Native filesystem permissions, process isolation, and egress
controls remain necessary.

Report friction with the package/SDK version, OS, exact command, and a
sanitized output sample. Do not include secrets, private tool arguments, or
customer data in a public issue. A reproducible developer workflow is useful
evidence; a passing synthetic check alone is not adoption or production proof.
