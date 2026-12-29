# Keep Jira edits while refusing deletions

Run this from the repository root using Python 3.12. This tests the local source revision, including its semantic opt-out fix. Use revision v2.2.8 or later for the local scoring refusal. Version 2.2.7 lacks that fix.

Install the proxy and both community mcp-atlassian versions in separate environments. Installation requires package access. No Jira account, API key or cloud endpoint is required to run the check.

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe .
uv venv .old --python 3.12
uv venv .new --python 3.12
uv pip install --python .old/Scripts/python.exe mcp-atlassian==0.25.1
uv pip install --python .new/Scripts/python.exe mcp-atlassian==0.25.2
.venv/Scripts/python.exe examples/jira-upgrade/demo.py (Resolve-Path .old/Scripts/python.exe) (Resolve-Path .new/Scripts/python.exe) evidence.json
```

Pass absolute paths to trusted Python interpreters. The optional last argument creates a new file and refuses to overwrite an existing one. Allow a few minutes. The demo requires assertions. Success ends with `PASS: 40 calls across 8 sessions`. On other platforms use bin/python instead of Scripts/python.exe. The dedicated workflow exercises Linux and Windows.

## How to read the result

- A real local stdio proxy runs each actual connector against a disposable loopback HTTP recorder using a dummy token and two enabled tools. The recorder returns synthetic Jira-shaped responses. It records HTTP requests independently of the gateway. It has no persistent issue state.
- Both tools keep their names. The new fields are action on jira_edit_comment and delete_attachments on jira_update_issue. On 0.25.1, the packaged gateway allows those requests and the connector rejects unsupported arguments. On 0.25.2 the same packaged policy permits five DELETE requests across four calls. One call contains two IDs.
- The second configuration copies the bundled rules and adds two local YAML rules. The unsigned override is scoped to the demo process only. Do not copy that override into a deployment. The mixed edit and deletion is blocked in full. An edit that simply mentions deletion can still pass.
- Each version runs one continuous eight-call session per configuration. After repeated blocks the final benign call in the custom sequence is refused locally under RISK-REVIEW-DISABLED. Scoring was explicitly disabled. Four independent two-call controls on the new connector isolate the field rules from accumulated session risk.
- The JSON contains both schemas, fixture arguments, decisions, rule IDs, responses and observed HTTP methods, paths and bodies. Internal GETs are expected. Successful assertions require an error and zero recorded requests for a policy denial, and the expected mutation methods and paths for each successful operation, including the exact PUT payload.

Scope is limited to these named tools, argument forms and this local configuration. The rules are examples, not exhaustive Jira authorization. Compact dispatch, real Jira permissions, OAuth, remote transports, and actual persisted changes are untested. The connector is third-party code. The local socket guard is a test precaution and does not provide OS-level isolation.
