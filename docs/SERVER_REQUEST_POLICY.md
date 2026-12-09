# Server-originated MCP requests

McpVanguard denies requests sent by an upstream server to the MCP client by default. This includes methods such as `roots/list` and `sampling/createMessage`, which can expose client context or cause client-side model work.

This allowlist applies only to the `legacy_stateful` protocol profile. In the MCP `2026-07-28` profile, servers do not initiate standalone JSON-RPC requests; roots and sampling use the multi-round-trip pattern instead. McpVanguard does not implement that pattern in this release. A legacy server-originated request received while the stateless profile is active is audited as blocked and closes the proxy pump, even if the method appears in the allowlist. See the [MCP message-pattern specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns).

An operator can allow specific methods with `VANGUARD_SERVER_REQUEST_ALLOWLIST`, using a comma-separated list of exact method names. A method is forwarded only if the MCP client advertised the corresponding capability in its `initialize` request:

```text
VANGUARD_SERVER_REQUEST_ALLOWLIST=roots/list,sampling/createMessage
```

Allowing a method is explicit permission for that upstream server to request the corresponding client action, but it is forwarded only if the client advertised the matching MCP capability during `initialize`. McpVanguard audits the request and its correlated client response, rejects uncorrelated responses, and performs basic response-shape checks. For `roots/list`, it checks that each returned root has a string `uri`; it does not decide whether a particular root URI is appropriate to disclose. For `sampling/createMessage`, it checks that the result is an object; it does not inspect or constrain the model-generated content.

Operators should enable only methods required by a known workflow and trust the MCP client to apply its own user-approval and data-access rules. This control is not filesystem containment, client-side consent, or a model-output safety filter.

Server-to-client notifications without IDs are not covered by this request allowlist; the current proxy request-policy path drops them. This can suppress legacy progress or logging notifications. Notification forwarding needs a separate compatibility policy and is not implied by allowing `roots/list` or `sampling/createMessage`.

## Correlation and resource limits

An allowlisted request must have a correlatable string or integer JSON-RPC ID. McpVanguard keeps at most 64 server-originated requests outstanding per proxy session. A new request that exceeds that limit receives a JSON-RPC policy error from McpVanguard and is not forwarded. Reuse of an ID that is still outstanding is treated as an upstream protocol error and closes the session, so the existing correlation cannot be overwritten. There is no per-request timeout: an entry remains until a parseable client response with that ID arrives or the proxy shuts down. An unparseable client frame cannot safely clear a correlation. If a client does not answer, the 64-request cap bounds memory use but later server-originated requests will be rejected until the session ends.

A client reply is forwarded only when it matches an outstanding ID and is a valid JSON-RPC 2.0 response with exactly one object-shaped `result` or a well-formed `error`. `roots/list` results must also contain a `roots` array whose entries have string `uri` fields. `sampling/createMessage` results receive only the generic object-shape check. A malformed reply with a correlatable pending ID is audited, consumes that correlation, and is returned to the upstream server as a validation error; it is not forwarded as a successful client response. An unmatched or uncorrelatable response is dropped and audited.

When behavioral inspection is enabled, the server-originated request frame is included in the configured cumulative response-byte budget (`VANGUARD_BEHAV_PAYLOAD_LIMIT`, 10 KiB by default). If inspection blocks the frame or fails, McpVanguard records a BLOCK decision, returns a policy error to the upstream server, and does not send the request to the client or create a pending correlation. The byte budget is cumulative for the session/server tracking key and does not reset within the session.
