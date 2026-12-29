import { defineRailway, github, project, service } from "railway/iac";

// This repository manages only its own resources in the environment. Other
// repositories export their own partial name.
// See https://docs.railway.com/infrastructure-as-code#multi-repo-projects
export const partial = "McpVanguard";

export default defineRailway(() => {
  const McpVanguard = service("McpVanguard", {
    source: github("provnai/McpVanguard", { branch: "main", checkSuites: false }),
    build: { buildEnvironment: "V3", builder: "NIXPACKS" },
    deploy: { restartPolicyType: "ON_FAILURE", restartPolicyMaxRetries: 10 },
    start: "/opt/venv/bin/python3 -m core.cli sse --host 0.0.0.0 --server \"$MCP_SERVER_COMMAND\" --behavioral",
    replicas: { "us-west2": 1 },
    networking: { privateNetworkEndpoint: "mcpvanguard" },
  });

  return project("McpVanguard", {
    variables: { managed: false },
    resources: [McpVanguard],
  });
});
