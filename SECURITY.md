# Security Policy

## Supported Versions

McpVanguard security updates currently target the active `2.2.x` release line. Earlier lines do not receive routine security updates. Critical guidance for an older line may be published, but a backport is not promised.

| Version | Supported |
| ------- | --------- |
| 2.2.x   | Yes |
| 2.1.x   | No |
| 2.0.x   | No |
| < 2.0   | No |

## Reporting a Vulnerability

If you discover a security vulnerability in McpVanguard, do not open a public issue first. Use GitHub's private vulnerability reporting channel for this repository or email contact@provnai.com.

Include:

- a description of the issue
- affected version(s)
- reproduction steps or proof of concept, if available
- any suggested mitigation or operational impact you observed

Response expectations:

- we aim to acknowledge reports within 2 business days
- we aim to keep reporters informed during triage and remediation
- we prefer coordinated disclosure after a fix or mitigation is available

At this time, McpVanguard does not offer a formal bug bounty program or security SLA.

## Threat Model

McpVanguard makes policy decisions at the MCP request boundary, and only for traffic routed through the gateway. With relevant policy configured, it can help detect or block:

- common path traversal patterns in covered path arguments, when Safe Zones are configured
- selected command, URL, and metadata patterns in MCP requests
- selected repeated enumeration or suspicious behavior visible within a session

These are request-level controls, not guarantees about downstream effects. McpVanguard does not provide:

- OS-level filesystem isolation or protection from symlink and TOCTOU races in the upstream process
- network-egress enforcement for direct sockets, redirects, DNS changes, or traffic outside the gateway
- filtering of arbitrary prompt-injection instructions returned in tool output
- protection against vulnerabilities inside the underlying MCP server or system-level exploits outside the MCP request path
- a guarantee that all prompt injection, model misuse, or unsafe downstream actions are prevented

McpVanguard should be treated as an enforcement layer and control boundary, not as a substitute for secure upstream server design, operational hardening, or infrastructure review.
