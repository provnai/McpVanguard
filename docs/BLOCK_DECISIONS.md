# How To Read McpVanguard Block Decisions

For an MCP tool call routed through McpVanguard, a `BLOCK` means the gateway withheld that request from the upstream server under the active policy profile. It does not mean the underlying process, other traffic, or every possible tool effect is sandboxed.

A block means "this request violates the active policy profile." It does not always mean "the user or agent is malicious." Legitimate admin, security research, incident-response, migration, and diagnostics workflows can look risky until safe zones, profiles, and thresholds are tuned for the deployment.

## Decision Fields

Structured JSON audit logs include `policy_explanation` when a request is inspected by the policy composer.

Some requests stop before the composer runs. Check the top-level `action`, `rule_id`
and `blocked_reason` for these hard rejections, including in audit mode.
`VANGUARD-MCP-INVALID-PARAMS` identifies an invalid tool name or argument container
(`-32602`). Preflight uses `VANGUARD-DEPTH-001`, `VANGUARD-SIZE-001` or
`VANGUARD-NUM-001` for its input limits (`-32001`). These requests never reach
the upstream. The rejection event omits argument contents.

Key fields:

| Field | Meaning |
|---|---|
| `active_profile` | The profile that shaped enforcement, such as `monitor`, `balanced`, or `strict`. |
| `final_verdict` | The final action after profile/mode adjustment. |
| `primary_layer` | The layer that drove the final verdict, such as `L1`, `L2`, or `L3`. |
| `primary_rule_id` | The main rule or finding behind the verdict. |
| `primary_rule_family` | Coarse family for triage, such as `safe_zone`, `semantic`, `behavioral`, or `auth`. |
| `supporting_findings` | Other warning/block findings that contributed context. |
| `raw_policy_action` | What the layers concluded before profile/mode adjustment. |
| `effective_policy_action` | What McpVanguard actually did after profile/mode adjustment. |
| `profile_effect` | Whether monitor/audit/strict changed the raw verdict. |
| `semantic_role` | Whether semantic scoring was `skipped`, `advisory`, or `escalated`. |
| `upstream_called` | Whether the decision permits forwarding. Confirm receipt at the upstream, since the gateway logs the decision before writing the request. |
| `operator_hint` | Short tuning guidance for the operator. |

When available, audit events also include `tool_capabilities`, a coarse list such as `filesystem_read`, `filesystem_write`, `network_request`, or `unknown`.

Structured JSON audit logs also include SIEM-oriented top-level fields:

| Field | Meaning |
|---|---|
| `audit_schema_version` | Stable audit schema identifier for downstream parsers. |
| `event_category` | Current value: `mcp.policy`. |
| `event_type` | Current value: `mcp.policy.decision`. |
| `event_outcome` | Normalized outcome such as `success`, `warning`, `review`, `would_block`, or `blocked`. |
| `event_severity` | Normalized severity such as `info`, `low`, `medium`, `high`, or `critical`. |
| `decision` | Final effective policy decision. |
| `raw_policy_action` | Layer-composed policy action before profile/mode adjustment. |
| `effective_policy_action` | Action McpVanguard actually applied. |

Agent-facing JSON-RPC errors stay intentionally brief unless `VANGUARD_EXPOSE_BLOCK_REASON=true` is set. Full explanations belong in operator logs and evidence streams, not necessarily in the model-visible error channel.

## Common Layers

| Layer | What It Usually Means |
|---|---|
| `AUTH` | Transport identity, JWT/JWKS, scope, claim, or destructive-tool policy failed. |
| `L0` | Preflight normalization or input-shape validation found unsafe structure. |
| `L1` | Deterministic rules or safe-zone boundaries blocked the request. |
| `L1.5` | Camouflage or trust-signal manipulation was detected. |
| `L2` | Semantic scoring escalated an ambiguous request. Treat this as advisor context, not the whole boundary. |
| `L3` | Session or behavioral risk triggered, such as repeated reads, enumeration, flooding, or high-entropy extraction. |

Per-session budget blocks are reported as L3/session-governor decisions:

- `VANGUARD-BUDGET-001`: tool calls per minute exceeded
- `VANGUARD-BUDGET-002`: risky calls per session exceeded
- `VANGUARD-BUDGET-003`: blocked attempts per session exceeded

## Safe-Zone Blocks

Safe-zone blocks use `VANGUARD-SAFEZONE-001` and usually mean a path-bearing tool attempted to access a path outside the configured workspace.

The `safe_zone` explanation includes:

- requested argument field
- requested path
- allowed-prefix summary
- a reminder that outside-policy access is not automatically malicious

If benign work is blocked:

1. Confirm the MCP tool should be allowed to touch that path.
2. Add the narrowest possible prefix to `rules/safe_zones.yaml`.
3. Re-run the request in `monitor` or `balanced`.
4. Promote to `strict` only after the expected workflow is clean.

Do not disable safe zones globally to fix one workflow. Tune the perimeter to the real tool surface.

## Recommended Rollout

Use profiles as a rollout ladder:

| Phase | Profile | Goal |
|---|---|---|
| Discovery | `monitor` | Log would-block traffic without stopping workflows. |
| Tuning | `balanced` | Enforce high-confidence threats while finding false positives. |
| Higher enforcement | `strict` | Use only after Safe Zones, auth, and expected benign workflows have been validated; this profile is not a production-readiness guarantee. |

For hosted deployments, always configure transport auth before using public/non-loopback binds. In `strict`, public binds fail closed unless API-key auth or OAuth/JWKS auth is configured.

## Common Benign Workflows That Can Look Risky

These workflows deserve careful tuning rather than blanket allow rules:

- incident-response scripts reading logs and credential-adjacent filenames
- documentation or training material containing exploit strings
- security audit commands that include destructive examples
- migration jobs touching many files quickly
- admin workflows that query internal URLs, cloud metadata-like paths, or private network ranges
- package-maintenance commands that resemble supply-chain hooks

The safest pattern is to start in `monitor`, review `policy_explanation`, tune narrow safe zones and profile settings, then enforce.

## Benchmark Breakdowns

Benchmark reports include aggregate quality metrics and breakdowns such as:

- benign blocks by layer
- benign blocks by rule family
- malicious blocks by layer
- malicious blocks by rule family
- false negatives by expected rule
- expected-vs-actual action confusion matrix

Use these as release and tuning signals. They are corpus-scoped, not universal claims of zero false positives or complete attack coverage.

## Capability Inference

McpVanguard infers coarse capabilities from tool names, descriptions, and observed argument keys/values. This helps L3 behavioral tracking recognize renamed tools such as `fetch_document` or `save_document`.

Inference is heuristic. If your MCP server uses product-specific names, configure explicit overrides:

```bash
export VANGUARD_TOOL_CAPABILITIES_JSON='{"company_fetch": ["filesystem_read"], "company_save": ["filesystem_write"]}'
```

Capability labels help with audit triage and behavioral accounting. They do not replace safe zones, deterministic rules, auth policy, or normal OS/container isolation.

Repeated network-capable calls currently produce behavioral WARN/risk events rather than default blocks. This is intentional: many production agents call APIs frequently, so network capability labels are best used first for egress review, allowlist design, and session-risk monitoring.

Capability fingerprints also preserve inferred `tool_capabilities` for each tool when building server capability manifests. If a pinned manifest later implies a different capability class for the same tool, McpVanguard reports capability drift so operators can review whether the upstream server changed its effective tool surface.

Build the baseline from the upstream's own `tools/list` response, before gateway titles,
management tools or filtering. If you pinned an enriched listing, review the differences
against a fresh upstream capture before enabling blocking. Alongside names, input schema
hashes and inferred capabilities, verification compares the pinned title, description
hash and annotations. A null title or description hash pins its absence. Older entries
that omit these metadata keys skip the corresponding checks. Tool `outputSchema`,
`_meta` and icons are outside this fingerprint.

On upgrade, a manifest captured from the previous gateway-enriched listing can report
drift even if the upstream has not changed: the gateway may have added a title or
management tools. With block policy this can reject the listing. Compare the old pin
with a fresh capture taken directly from the trusted upstream, investigate every
difference, and only then create a replacement baseline. If signature verification
is enabled, sign the replacement with a trusted key using your established process.
Do not silently re-pin or disable blocking to accept an unexplained difference.

With `VANGUARD_CAPABILITY_MANIFEST_FILE` set, the default `warn` policy logs
`VANGUARD-CAPABILITY-DRIFT` and passes the listing through the usual response checks.
`VANGUARD_CAPABILITY_MANIFEST_POLICY=block` rejects a drifting listing. To identify
changed fields offline, run `vanguard capability-verify --manifest-file baseline.json --tools-file tools.json`
and include `--initialize-file` if the baseline also pins initialization.
