# McpVanguard — Current technology stack

This describes the McpVanguard `2.2.6` release-candidate source tree. [`pyproject.toml`](../pyproject.toml) is the canonical package metadata. `requirements.txt` mirrors the full deployment dependencies; it does not express the separate optional extras. Older notes that describe FastMCP or kernel-backed Safe Zones do not describe this implementation.

## Runtime and core dependencies

- Python `>=3.11`.
- `mcp>=2,<3` and Pydantic 2 for MCP protocol types and validation.
- `asyncio` and Python subprocess/stream APIs for the local stdio proxy.
- Starlette and Uvicorn for the hosted HTTP/SSE service.
- PyYAML for rule and policy configuration; `jsonschema` for schema validation.
- `cryptography` for signature-related verification and signing code.
- HTTPX for configured HTTP integrations, including semantic inspection providers.
- `python-dotenv` for optional environment-file loading.
- Typer and Rich for the `vanguard` command-line application.

## Optional dependency groups

The optional extras are declared in `pyproject.toml`:

- `redis` and `hosted` install Redis support for shared behavioral state.
- `re2` installs Google's RE2 binding for the optional regex backend.
- `full` combines RE2 and Redis and includes `uvloop` on non-Windows platforms.
- `dev` installs pytest, pytest-asyncio, RE2, and Redis for development and CI.

The core proxy does not require `uvloop`. When installed on non-Windows systems, the proxy can select it automatically unless it is disabled by environment configuration or the Railway/Nixpacks environment markers. This document makes no latency or throughput claim based on it.

## Runtime shape

The package exposes the `vanguard` CLI through `core.cli:app`. McpVanguard can run as a local stdio proxy or as a hosted gateway. Its configured protocol profiles include `legacy_stateful` and `mcp_2026_07_28_stateless`; profile-specific behavior is implemented in the proxy and compatibility layer.

Semantic inspection is optional and configuration-dependent. A configured provider may receive normalized MCP call data, including argument values; use an approved local or private endpoint when those values must remain inside a controlled environment. The feature is not enabled by default in every profile.

## Security boundaries

- Safe Zones check covered path-like arguments before forwarding. They are application-layer request checks, not kernel or operating-system filesystem isolation.
- URL/IP destination rules inspect selected values in routed MCP arguments. They do not control direct sockets, DNS resolution, redirects, or network traffic that bypasses the gateway.
- Tool-call checks apply only to traffic routed through McpVanguard. The gateway does not scan arbitrary model prompts or sanitize arbitrary tool-output text for prompt injection.
- Structured policy logs are not automatically signed, externally anchored, or independently verifiable evidence. Those properties depend on separate receipt, VEX/CHORA, and deployment workflows.

For deployment constraints and evaluation limits, see [`SECURITY.md`](../SECURITY.md), [`SAFE_ZONES.md`](SAFE_ZONES.md), and the [filesystem evaluation notes](FILESYSTEM_WALKTHROUGH.md).
