# McpVanguard security handoff review

> Historical review: this document describes a separate pre-release candidate and its local test run. Its implementation status and results do not describe the current public main branch. Assess later revisions against their own source and CI evidence.

Reviewed 8 December 2026 against the coworker’s CTO handoff and reproducers. The clean reference remains at `cf0ef72dacfde5c49f698480a0fa3bbe6ad5dc7b` (`v2.2.2`). Changes and tests are isolated on `codex/security-handoff-review`; the active ProvnAI tree was not edited.

## Decision

The audit’s main conclusion holds: the pinned build has exploitable gaps in several request-policy, identity, timeout, and update boundaries. The cited high-priority cases were reproducible on the reference. The candidate closes the demonstrated Safe Zone aliases, unverified-claim escalation, legacy SSE principal mismatch, semantic-timeout fail-open, malformed-request crashes, unsigned vendor-rule reload, and unaudited server-originated request paths.

This does not make McpVanguard an OS sandbox, network-egress firewall, or prompt-injection filter. The full local e2e sweep still forwards a base64-encoded metadata URL string and untrusted tool output. Those are material residual boundaries, described below. Do not market the candidate as preventing arbitrary filesystem access, arbitrary outbound connections, or indirect prompt injection.

## Execution order and disposition

| Priority | Findings | Candidate disposition | Remaining work before a production claim |
|---|---|---|---|
| P0 — policy and identity boundaries | F20, F21, F22–F25, F39–F41, F43–F45 | Implemented and covered by unit tests or local-wire probes. | Review and merge only after human code review. Unknown tool aliases and the limits of network policy remain. |
| P1 — integrity and liveness | F26, F29, F30, F35–F38, F46 | Implemented. Signed rules, fleet validation, malformed-frame handling, and response-pump shutdown now fail closed. | Fleet replacement rolls back ordinary write failures and leaves detectable signature/hash mismatch after an interrupted swap; it is not a single filesystem transaction across power loss. |
| P2 — product contract and test hygiene | F19, F27, F28, F31–F34, F42 | Fixed or reclassified as noted in the finding table. | Keep the remaining limitations explicit. A cumulative response budget has no in-session reset; output scanning and actual egress/OS containment are separate product work. |

F37/F38 were latent on the pinned build because F36 stopped fleet sync before any download. Since this candidate makes sync reachable, it fixes the path and complete-bundle validation together; it does not ship a one-line F36-only enablement.

## Verification

- Full candidate test suite: **707 passed, 2 skipped**. Captured in [`full-pytest-final.txt`](../evidence/after/full-pytest-final.txt). The run used the isolated Python 3.12.14 review environment, disabled external semantic providers, and included the newly collected security and hardening tests.
- Full local stdio matrix: **58 cases**, 29 per profile. No crash, no hang, and no setup failure. Outcomes: 28 blocked; 24 explicit protocol errors; 4 reached the inert witness in expected residual/benign cases; 2 returned untrusted prompt-injection text. The only processes that were no longer alive were the two sessions intentionally closed after unsupported Content-Length framing. See [pinned results](../evidence/before/e2e_stress.json) and [candidate results](../evidence/after/e2e_stress.json).
- Path-key, Unicode-key, and case-alias cases (`file_path`, fullwidth `ｐａｔｈ`, zero-width `pa​th`, `Read_File`) were blocked in both balanced and strict. The synthetic read→write→fetch chain stopped at the read: no canary was returned, and the witness received no write or fetch follow-up. See [`chain_attack_stress.json`](../evidence/after/chain_attack_stress.json), [`chain_http_stress.json`](../evidence/after/chain_http_stress.json), and [`path_key_matrix.json`](../evidence/after/path_key_matrix.json).
- F25 timeout tests use local mocks. Strict blocks the delayed scorer request and allows the next safe request after the scorer recovers. A separate balanced test seeds the session in DEGRADE without a read flood, verifies a timeout block, then verifies same-session recovery. In the broader balanced stress scenario, 32 rapid reads deliberately accumulated behavioral warnings before the timeout; the timeout then crossed the configured risk BLOCK threshold and terminated the session. That is the existing risk policy’s expected action, not the isolated F25 recovery test.
- F43’s real SDK transport probe models session owner A and a different authenticated caller B: B receives 404 and the session stream gets no message; a same-principal POST receives 202 and is queued. See [`legacy_sse_auth_binding_probe.json`](../evidence/after/legacy_sse_auth_binding_probe.json).
- F44’s mixed valid API key plus forged unsigned Bearer token is rejected before principal creation or mutation. API-key-only remains non-admin. The rules engine in the probe is in memory. See [`unverified_claims_api_key_escalation_probe.json`](../evidence/after/unverified_claims_api_key_escalation_probe.json).
- F45 defaults to deny. `roots/list` and `sampling/createMessage` were denied, audited, and answered with JSON-RPC `-32601` in balanced and strict; none reached a client. No root contents were read and no model was called. See [`server_initiated_request_probe.json`](../evidence/after/server_initiated_request_probe.json).
- F29 tampering with signed `network.yaml` makes reload fail with a hash mismatch while the active 53-rule set remains unchanged. The separate Safe Zones file is intentionally operator-owned and configurable. See [`manifest_tamper_probe.json`](../evidence/after/manifest_tamper_probe.json).
- Benchmarks: MCP-38 passed **17/17** in balanced and strict. Monitor recorded **15 matches plus 2 intentional SHADOW-BLOCK profile deltas**, with zero unclassified failures. Strict v2.13 encoded-boundary cases had **8 matches plus 2 intentional WARN→BLOCK profile deltas**. These deltas are reported separately from genuine failures. See the [monitor](../evidence/after/benchmark_monitor.json), [balanced](../evidence/after/benchmark_balanced_mcp38.json), [strict](../evidence/after/benchmark_strict_mcp38.json), and [strict v2.13](../evidence/after/benchmark_strict_v213.json) results.
- `python -m core.demo_verify` passed both raw and guarded synthetic sessions. No real file or network target was used; see [`demo-verify.json`](../evidence/after/demo-verify.json).

Before and after artifacts are catalogued in [`evidence/README.md`](../evidence/README.md). The reference clone was not changed. The e2e matrix, stress scripts, provider mock, and fleet HTTP tests were run locally; no external service or customer system was contacted. I did not run `pip-audit` or live URL checks locally because that environment lacked external network access. The repository’s [Python Dependency Audit workflow](https://github.com/provnai/McpVanguard/actions/runs/47999113476) runs `python -m pip_audit`; it passed on main commit `b47d511`. Live URL checks remain unperformed.

## Finding-by-finding triage

| Finding | Assessment | Result / qualification |
|---|---|---|
| F19 | Confirmed; usability issue, not a security bypass. | Windows command parsing now uses the platform parser and preserves quoted paths. A raw executable path containing spaces remains ambiguous: users must quote it. The candidate does not promise to infer missing quotes. |
| F20 | Confirmed. | Path-bearing keys include the observed aliases and are selected after Unicode/case normalization. The path matrix and e2e witnesses block them. This is a conservative key list, not complete schema-derived path discovery. |
| F21 | Confirmed for the tested Unicode key aliases. | NFKC and format-character stripping are applied when matching path keys, so fullwidth and zero-width path keys hit Safe Zones. The original key is preserved in the forwarded object when a request is allowed; arbitrary downstream duplicate-key semantics are not universally normalized or rejected. |
| F22 | Confirmed. | Non-object `arguments` now receive correlated `-32602`; the proxy stays alive. |
| F23 | Confirmed. | Non-object `params` are rejected before preflight with a protocol error; no proxy crash. |
| F24 | Confirmed. | Deep parser recursion is caught and answered with `-32700`; the process remains live. |
| F25 | Confirmed. | The semantic task no longer swallows parent cancellation. The outer timeout produces a correlated block under fail-closed configuration. Strict and isolated balanced recovery tests pass. A pre-existing risk score at the BLOCK threshold still terminates a session by design. |
| F26 | Confirmed. | Malformed JSON and oversized frames now return explicit errors. Content-Length framing is unsupported; it is audited, rejected, and closes the stdio session rather than leaving an incomplete body pending. The deployment guide now states the transport contract. |
| F27 | Confirmed; not an enforcement feature in this candidate. | Plain untrusted tool output still reaches the agent. The docs describe the output trust boundary; scanning/labeling is not implemented. Both prompt-injection witness cases were forwarded as text only. |
| F28 | Confirmed behavior; reclassified as a cumulative budget. | The implementation counts response bytes across a session, not per response. Documentation now says so. Once the session budget is exhausted, later responses block until a new session; there is no reset within the same session. Keep this explicit in product UX. |
| F29 | Confirmed. | A complete signed vendor-rule manifest and detached signature are checked on load/reload. Disk-backed and packaged vendor rules are parsed from the exact text snapshot whose hashes were verified, preventing a verify-then-reopen gap. Tampering fails without replacing active rules. `strict_overlay.yaml` is pinned by a vendor hash; `safe_zones.yaml` is deliberately operator-owned and outside the vendor signature. Explicit unsigned-rule environment overrides weaken this boundary and must be treated as privileged configuration. |
| F30 | Confirmed. | Empty or invalid regex rules now fail validation rather than silently disabling a matcher or becoming catch-all rules. |
| F31 | Confirmed. | Packaged and repository benchmark YAML copies are synchronized and a test checks byte equality. |
| F32 | Confirmed. | Fuzz and hardening audit modules are collected by default; stale imports/assertions were repaired. They ran as part of the full suite. |
| F33 | Confirmed as a documentation mismatch. | The implementation delays whole frames coarsely; it is not a true byte-rate shaper. Docs and diagnostics now describe that accurately. Do not claim a precise 1 byte/sec governor. |
| F34 | Confirmed. | The hardening check now exercises the actual proxy path and fails through pytest assertions instead of printing a failure with exit code 0. |
| F35 | Confirmed. | The update CLI’s default repository is `provnai/McpVanguard`; URL construction is covered without a live request. |
| F36 | Confirmed. | Fleet sync now uses the shared manifest filename and its local mocked sync path reaches validation. No real update endpoint was contacted. |
| F37 | Confirmed as latent on the pinned baseline; fixed here because F36 is enabled. | The complete bundle is validated before replacement. Files are staged, replaced with rollback on ordinary errors, and trust metadata is installed last. This is fail-closed on detectable interruption, not a single crash-atomic multi-file filesystem transaction. |
| F38 | Confirmed as latent on the pinned baseline; fixed here with F36/F37. | Manifest filenames are constrained to the known rule set before fetch/install; path traversal and absolute destinations are rejected. Local probes show no outside write. |
| F39 | Confirmed. | `tools/call` requires a non-empty string tool name before downstream policy code; integer, null, list, and object inputs return `-32602` without terminating the proxy. |
| F40 | Confirmed for the demonstrated alias chain. | The schema-valid sensitive read is blocked before the canary is returned, so no later write/fetch is sent. This does not establish a general data-flow or outbound-destination control. |
| F41 | Confirmed for case and common version aliases. | Scope lookup and Safe Zone selection share canonical tool-name handling; `Read_File` and `read_file_v2` inherit the read-file policy. Arbitrary custom names that carry filesystem semantics still require capability/schema-bound policy. |
| F42 | Confirmed. | The `jail.py` header no longer claims TOCTOU protection. Safe Zones check request arguments; they do not bind the eventual upstream file open to a verified handle. |
| F43 | Confirmed, conditional on a second valid identity learning the legacy SSE session ID. | The authenticated principal is bound into the MCP SDK’s session-owner comparison. Different-principal POSTs are rejected before enqueue; same-principal POSTs remain accepted. |
| F44 | Confirmed within the API-key trust boundary. | Mixed API-key and Bearer credentials are rejected. Admin decisions require a verified Bearer/OAuth principal; an API key alone does not grant admin. This is not an unauthenticated bypass. |
| F45 | Confirmed as a missing policy boundary, not proof of data/model effects. | Server-originated requests default-deny and are audited. Explicit allow requires an operator allowlist plus the corresponding client-advertised capability; responses are correlated and shape-checked. Client consent and roots/sampling content are still outside this method gate. |
| F46 | Confirmed. | Malformed, nested-invalid, and non-object upstream frames are audited and now stop the response pump so a client does not wait indefinitely for an uncorrelatable response. Direct pump tests/probes cover this; no production client lifecycle was exercised. |

## Residual risk and non-claims

1. **Filesystem boundary:** Safe Zones are request-level checks. They do not prevent an upstream process from using symlinks, junctions, races, alternate path encodings, or an unrecognized tool schema. Use OS-level isolation for hostile tools.
2. **Network boundary:** URL rules inspect strings before an upstream call. The full e2e sweep still forwards a base64-encoded metadata URL string to the inert witness; the test does not prove a downstream tool decodes it. DNS rebinding, redirects, alternate address forms, and direct sockets are outside this gateway’s control. Use egress policy at the network layer.
3. **Tool-output instructions:** the candidate forwards plain prompt-injection text in tool output. Clients/models must treat tool output as untrusted until a separate output-scanning or isolation feature exists.
4. **Names and schemas:** common filesystem name and path-key aliases are covered. An arbitrary custom tool name with filesystem or network behavior cannot be safely classified from its display name alone; bind policy to trusted capability/schema declarations before claiming general alias coverage.
5. **Session identity:** legacy SSE now compares authenticated principal context, but possession of a session ID remains required to address the session. Streamable HTTP binding remains a separate control.
6. **Server→client requests:** defaults are deny. If an operator allowlists roots or sampling, the gateway does not independently decide whether returned roots are sensitive or whether sampled content is appropriate; the client’s own consent controls still matter.
7. **Rule overrides and fleet interruption:** unsigned local/fleet overrides are explicit privileged escape hatches. Multi-file replacement uses rollback and detectable integrity mismatch, not a true atomic directory swap across sudden power loss.

The separate analysis log also flags `provnai.com` renewal before 13 December 2026. This candidate work did not inspect registrar state or perform a renewal; verify that separately.
