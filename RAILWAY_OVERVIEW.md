# Host McpVanguard with Railway

McpVanguard is an open-source gateway for MCP requests. It applies configured
request and protocol checks to traffic routed through it, then forwards allowed
requests to an upstream MCP server. Railway can host the HTTP gateway for a
staged evaluation or a shared workflow.

## What this deployment provides

- A hosted MCP endpoint routed through McpVanguard.
- Configurable request policies and transport authentication.
- Audit events for decisions made by the configured inspection path.

The checks cover only the MCP methods, arguments, and rules implemented and
configured for the deployment. Validate them against the exact upstream server
and workflow before relying on enforcement.

## Security boundaries

McpVanguard is an additional protocol and policy layer. It does not provide
operating-system or container isolation for an upstream server, and its URL
checks do not restrict that server's network egress. Safe Zones check configured
path arguments; they cannot prevent alternate file access by the upstream
process. Arbitrary tool-result text is not scanned for prompt injection or
secrets by the default balanced profile.

Before exposing a hosted endpoint, follow the
[deployment guide](docs/DEPLOYMENT.md) to configure authentication, upstream
server commands, and any required origin restrictions. Use OS, container, and
network controls when process or egress containment is required.

## Related documentation

- [McpVanguard repository](https://github.com/provnai/McpVanguard)
- [Deployment guide](docs/DEPLOYMENT.md)
- [Railway deployment guide](docs/railway-deployment-guide.md)
- [Anthropic MCP tunnels](docs/ANTHROPIC_MCP_TUNNELS.md)
