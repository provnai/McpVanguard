# Privacy Policy for McpVanguard

**Last Updated: December 8, 2026**

McpVanguard ("we", "our", or "the software") is a security proxy tool designed for the Model Context Protocol (MCP). We prioritize user privacy and local-first data processing.

## 1. Data Collection and Processing
McpVanguard processes JSON-RPC messages between your AI agent and MCP servers at the gateway. In a local stdio deployment, that processing happens on your machine. A hosted gateway processes those messages in the environment where you deploy it.
- **Audit Logs**: Audit events go to the sink configured by the operator. Local deployments can write them to a local file; hosted deployments may use their platform's logging service. This software does not send audit events to ProvnAI by default.
- **Semantic Scoring**: Layer 2 is optional and may be enabled by profile or operator configuration. In this source revision, session escalation cannot enable disabled scoring. In enforce mode, a degraded session can instead refuse a tool call locally with RISK-REVIEW-DISABLED. This flag controls the scorer only. When enabled, the configured provider receives the normalized MCP tool-call request, including tool name and argument values, plus security annotations. This can include paths or other user data. Supported backends include Ollama, a custom OpenAI-compatible endpoint, OpenAI, and MiniMax. Requests to remote providers leave your deployment and are subject to that provider's terms and retention settings; use Ollama or a private/local endpoint when request data must stay within your environment. The first configured provider is selected.

## 2. Telemetry and Analytics
McpVanguard does **not** include tracking, analytics, or home-calling telemetry. No usage data, IP addresses, or metadata are collected by ProvnAI.

## 3. Optional VEX Service Handoff
If `VANGUARD_VEX_KEY` is configured, the open-source client can send sanitized metadata for blocked calls to the separately operated VEX service. The current client includes the session identifier, tool name, MCP method, action, decision layer, rule identifier, and a coarse risk indicator; it does not include raw tool arguments. This repository's client does not create a blockchain anchor or independently verify the returned receipt. Storage, retention, access, and any anchoring by the remote VEX/CHORA service depend on that service and are not established by this client code.

## 4. Third-Party Services
McpVanguard may interact with:
- **MCP Servers**: Local or remote servers you choose to proxy.
- **LLM Backends**: For semantic intent analysis, if enabled. A cloud backend receives normalized tool-call requests and security annotations as described above.
- **VEX Service**: For sanitized blocked-call metadata, if configured. This client does not itself provide decentralized or independently verifiable logging.

## 5. Contact
For privacy-related inquiries, please contact:
**ProvnAI Security Team**  
Email: [contact@provnai.com](mailto:contact@provnai.com)  
Web: [provnai.com](https://provnai.com)
