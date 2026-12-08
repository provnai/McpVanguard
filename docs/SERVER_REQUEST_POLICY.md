# Server-originated MCP requests

McpVanguard denies requests sent by an upstream server to the MCP client by default. This includes methods such as `roots/list` and `sampling/createMessage`, which can expose client context or cause client-side model work.

An operator can allow specific methods with `VANGUARD_SERVER_REQUEST_ALLOWLIST`, using a comma-separated list of exact method names. A method is forwarded only if the MCP client advertised the corresponding capability in its `initialize` request:

```text
VANGUARD_SERVER_REQUEST_ALLOWLIST=roots/list,sampling/createMessage
```

Allowing a method is explicit permission for that upstream server to request the corresponding client action, but it is forwarded only if the client advertised the matching MCP capability during `initialize`. McpVanguard audits the request and its correlated client response, rejects uncorrelated responses, and performs basic response-shape checks. For `roots/list`, it checks that each returned root has a string `uri`; it does not decide whether a particular root URI is appropriate to disclose. For `sampling/createMessage`, it checks that the result is an object; it does not inspect or constrain the model-generated content.

Operators should enable only methods required by a known workflow and trust the MCP client to apply its own user-approval and data-access rules. This control is not filesystem containment, client-side consent, or a model-output safety filter.
