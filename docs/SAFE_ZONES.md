# Safe Zones

Safe Zones apply configured path-policy checks to recognized path-like arguments in routed MCP tool calls. When an inspected argument falls outside its tool's configured prefixes, McpVanguard blocks that call before forwarding it.

Safe Zones do not confine the upstream process or cover every way a tool can access files. The filesystem may also change between inspection and use. Treat them as a useful request-level control and tune them for the deployment; use OS or container isolation where stronger containment is needed.

## Default Example

`vanguard init` creates an empty operator-owned `safe_zones.yaml` so it does not guess
which paths or tool names are appropriate for your server. Configure the file for the
upstream server you actually run before relying on path checks.

The packaged example policy uses conservative workspace roots:

```yaml
- tool: read_file
  allowed_prefixes:
    - /workspace
    - 'C:\mcp-workspace'
  max_entropy: 7.0
  recursive: true

- tool: read_resource
  allowed_prefixes:
    - /workspace
    - 'C:\mcp-workspace'
  recursive: true

- tool: write_file
  allowed_prefixes:
    - /workspace/output
    - 'C:\mcp-workspace\output'
  recursive: true

- tool: list_directory
  allowed_prefixes:
    - /workspace
    - 'C:\mcp-workspace'
  recursive: true

- tool: copy_file
  allowed_prefixes: []
  allowed_prefixes_by_key:
    source:
      - /workspace
      - 'C:\mcp-workspace'
    destination:
      - /workspace/output
      - 'C:\mcp-workspace\output'
  recursive: true

- tool: move_file
  allowed_prefixes: []
  allowed_prefixes_by_key:
    source:
      - /workspace
      - 'C:\mcp-workspace'
    destination:
      - /workspace/output
      - 'C:\mcp-workspace\output'
  recursive: true
```

These paths are examples, not universal defaults for every project. If your MCP server is allowed to work in `C:\Users\alice\project` or `/srv/app`, update `rules/safe_zones.yaml` before enforcing traffic.

## Official Filesystem Server Example

For a starting profile covering the path-bearing tools in the official
`@modelcontextprotocol/server-filesystem` 2.4.3 package, copy
[`docs/examples/filesystem-server-2.4.3.safe_zones.yaml`](examples/filesystem-server-2.4.3.safe_zones.yaml)
as `safe_zones.yaml` in a fresh rules directory created by `vanguard init`. Replace both example roots with the exact paths
allowed by your upstream server. The profile includes the deprecated `read_file`
alias and checks each item in `read_multiple_files.paths`.

For a disposable trial, keep the gateway configuration outside the server roots.
Set the read and listing tools to your input directory. Set write, append, edit,
and create tools to a separate output directory. The profile gives copy and move
separate source and destination roots: read from the input workspace and write to
the output directory. Keep the input directory read-only on the server where
possible. Use absolute paths.

When no exact zone exists for a tool, the engine groups documented official
filesystem aliases under the read, write, and listing policies. An exact zone
for a specific tool takes precedence, so operators can give aliases different
roots when needed. A namespaced name such as `fs__read_text_file` or
`filesystem.read_text_file` matches the exact final tool name first. Add an
explicit Safe Zone for custom tools and their actual path argument keys.

In an earlier Windows trial with server 2.4.2 and Node 24.22.1 the 16-tool discovery response alone
exceeded the default cumulative 10 KiB session budget. For that short trial,
set these environment variables in the process launching the gateway:

```text
VANGUARD_BEH_PAYLOAD_LIMIT=65536
VANGUARD_MODE=enforce
```

64 KiB was sufficient for discovery and four small calls. Larger budgets allow
more data through. Choose a limit for your workflow. A BEH-004 response block
can occur after an upstream write. Check the resulting state before retrying.

This profile covers routed tool calls and local `file://` `resources/read`
requests. Those resource requests are checked against the `read_resource` roots.
Other URI schemes are not interpreted as local filesystem paths. Keep the
upstream filesystem server's own allowed-directory settings and operating-system
permissions in place; use its read-only options when the workflow permits.
Inspect the upstream `tools/list` result when changing server versions because
tool names and argument schemas can change. Copy and move source/destination
keys are configured separately so output writes do not inherit the wider read
root.

### Reproduce the installed-wheel comparison

In a fresh Python 3.12 virtual environment with Node 24, from this checkout,
run `python -m pip install .`, then `npm ci --prefix scripts/filesystem-evaluation --ignore-scripts --no-audit --no-fund`
and `python scripts/check_filesystem_wheel.py --report comparison.json`. Use an ordinary path without
literal braces, which can trigger CMD-010. The check uses synthetic files,
enforce mode, balanced profile and a cumulative 64 KiB budget. The JSON report
records the installed package and upstream versions, observed call IDs, gateway
audit decisions and fixture outcomes without including temporary paths.

Both runs configure an upstream read-only input directory and writable output.
The gateway trial customizes the example to permit append in output but
restrict write_file to staging. It limits multi-file reads to input.

| Operation | Native alone | With gateway |
| --- | --- | --- |
| Read input | Allowed | Allowed |
| Replace read-only input | Server rejects | Blocked before forwarding |
| Append to existing output report | Allowed | Allowed |
| Replace that same report via write_file | Allowed | Blocked before forwarding |
| Edit a staged file, create a directory and write a new file | Allowed | Allowed |
| Read input and output together | Allowed | Blocked before forwarding |
| Read two input entries | Allowed | Allowed |

The check compares 16 tool names and selected schema fields, nine calls per
run, relay IDs and final file contents. It also checks gateway audit decisions.
This illustrates a per-tool restriction. It does not establish immutable
storage or test every tool. Where native read-only roots suffice, use them.

## Recommended Rollout

1. Start with `monitor` profile and review audit logs.
2. Set `allowed_prefixes` to the smallest real project directories your tools need.
3. Use separate read and write prefixes when possible.
4. Keep write access narrower than read access.
5. Move to `balanced` only after normal workflows are represented in the safe-zone file.
6. Consider `strict` only after Redis and semantic settings are intentional and expected workflows have been validated. It is a higher-enforcement profile, not a production-readiness guarantee.

## Common Patterns

Developer workspace:

```yaml
- tool: "read_file"
  allowed_prefixes:
    - "/home/dev/project"
  recursive: true

- tool: "write_file"
  allowed_prefixes:
    - "/home/dev/project"
  recursive: true

- tool: "list_directory"
  allowed_prefixes:
    - "/home/dev/project"
  recursive: true
```

Read-mostly documentation bot:

```yaml
- tool: "read_file"
  allowed_prefixes:
    - "/srv/docs"
  recursive: true

- tool: "write_file"
  allowed_prefixes:
    - "/srv/docs/generated"
  recursive: true
```

Hosted single-purpose tool:

```yaml
- tool: "read_file"
  allowed_prefixes:
    - "/app/data"
  recursive: true

- tool: "write_file"
  allowed_prefixes:
    - "/app/output"
  recursive: true
```

## Important Behavior

- Safe-zone blocks are deterministic and happen before semantic scoring can soften the result.
- Documented official filesystem aliases and namespaced variants use the matching Safe Zone; custom tools still need an explicit policy.
- `allowed_prefixes_by_key` overrides the tool-wide roots for selected argument keys. An explicitly empty override denies that key.
- A safe-zone block is not a false positive if the requested path is outside the operator-defined perimeter.
- If many benign requests are blocked by `VANGUARD-SAFEZONE-001`, your safe-zone file likely does not match the real MCP server workspace.
- If no safe zones are configured for a tool, that tool falls back to the rule and policy layers.
- `recursive: false` means direct children only; use `recursive: true` when nested project access is expected.

## Built-in Sensitive Path Checks

The rules layer also blocks selected credential-bearing path arguments even when no Safe Zone is configured for the tool. The current built-in path floor recognizes the `.ssh`, `.aws`, `.gnupg`, `.kube`, and `.docker` directories; `.netrc` and `.npmrc`; Google Cloud `application_default_credentials.json`; and SSH host private keys under `/etc/ssh`.

Path matching normalizes slash direction and lexical dot segments such as `/etc/./passwd`, while retaining the original path value for traversal checks. Local `file://` URIs are decoded before credential classification; absolute remote URL values in URL-like fields are excluded from filesystem-path matching, while local path values in the ambiguous `target` field still receive checks. These are string-level checks on covered path arguments: they do not read file contents, resolve symlinks, or provide OS-level isolation. Generic `.gitconfig` paths are not blocked by filename alone.

## Release Claim Guidance

Safe Zones should be described as request-level path-policy checks for configured filesystem arguments. Do not describe them as a complete sandbox for all tool behavior. They constrain path-bearing MCP calls; they do not replace operating-system sandboxing, container hardening, network-egress policy, or least-privilege credentials.
