# Can an agent label an issue without closing it?

Choose **one** way to run the demo below. Start in `examples/issue-write-demo`
or download [demo.py](demo.py) and [issue.yaml](issue.yaml) into the same folder
and open a terminal there.

## Run with uv

    uv run --python 3.12 demo.py

## Run with Python and pip

With Python 3.12 installed, run the block for your system from the demo folder.

Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install mcp-vanguard==2.2.7
.\.venv\Scripts\python.exe demo.py
```

macOS or Linux

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install mcp-vanguard==2.2.7
.venv/bin/python demo.py
```

To save the evidence, append ` --json > my-run.json` to the command that runs `demo.py`.

The first install needs access to packages or a local cache. The demo itself
runs locally without accounts, tokens, GitHub access or an AI model.

## What to check

Look for 5/5 verified. Only IDs 3, 6 and 7 should reach the synthetic handler.
IDs 4 and 5 explicitly request closure. Both should be blocked by ISSUE-001.
The mixed update is refused as a whole. It does not apply the label separately.

The [custom policy](issue.yaml) matches `state: closed` on `issue_write`.
It leaves the word “closed” in body text and the same state on `preview_state`
alone. This example rule is separate from the default McpVanguard rules.
The proxy runs in balanced mode with enforcement on and semantic scoring disabled.
Only the temporary proxy permits an unsigned local rules directory containing the example rule.
Do not use that directory in place of a production policy.

The client sends one call at a time through the installed stdio proxy.
The handler writes its own receipt before replying. The verifier compares the
entire ordered receipt list, including IDs and arguments, with the expected deliveries.
It pairs audit events by order because these events lack request IDs. Any mismatch
fails the run. [Example receipts](receipts.json) show one synthetic run.
Event IDs and times will vary.

No real issue is changed. Receipts show only delivery to the synthetic handler.
Live GitHub integration and downstream business effects were not tested.
