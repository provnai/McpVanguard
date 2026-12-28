import asyncio
import json
import logging
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from core import capability_fingerprint
from core.behavioral import clear_state, get_state
from core.models import InspectionResult, RuleMatch
from core.proxy import ProxyConfig, VanguardProxy
from core.session import SessionState
from core.session_isolation import derive_server_id


class _CapturingWriter:
    def __init__(self):
        self.chunks = []

    def write(self, data: bytes):
        self.chunks.append(data)

    async def drain(self):
        return None


@pytest.fixture(autouse=True)
def clean_audit_logger():
    audit = logging.getLogger("vanguard.audit")
    for handler in list(audit.handlers):
        audit.removeHandler(handler)
        handler.close()
    yield
    for handler in list(audit.handlers):
        audit.removeHandler(handler)
        handler.close()


@pytest.mark.asyncio
async def test_blocked_response_returns_jsonrpc_error():
    config = ProxyConfig()
    config.behavioral_enabled = True
    config.expose_block_reason = True

    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._session = SessionState(session_id="resp-block")
    proxy._write_to_agent = AsyncMock()

    stdout = MagicMock()
    stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":1,"result":{"content":"secret"}}\n',
        b'',
    ])
    proxy._server_process = MagicMock()
    proxy._server_process.stdout = stdout

    resp_result = InspectionResult.block(
        reason="response blocked",
        layer=3,
        rule_matches=[RuleMatch(rule_id="BEH-006", severity="CRITICAL")],
    )

    with patch("core.behavioral.inspect_response", new=AsyncMock(return_value=resp_result)):
        await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_awaited_once()
    payload = json.loads(proxy._write_to_agent.await_args.args[0])
    assert payload["id"] == 1
    assert payload["error"]["data"]["rule"] == "BEH-006"
    assert "response blocked" in payload["error"]["message"].lower()


@pytest.mark.asyncio
async def test_throttled_response_preserves_single_frame():
    config = ProxyConfig()
    config.behavioral_enabled = True

    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._session = SessionState(session_id="resp-throttle")
    writer = _CapturingWriter()
    proxy.agent_writer = writer

    line = b'{"jsonrpc":"2.0","id":1,"result":{"content":"' + (b"x" * 2500) + b'"}}\n'
    stdout = MagicMock()
    stdout.readline = AsyncMock(side_effect=[line, b""])
    proxy._server_process = MagicMock()
    proxy._server_process.stdout = stdout

    # Phase 6: proxy derives server_id from its command; we must use the same key
    _server_id = derive_server_id(["dummy"])
    state = get_state("resp-throttle", _server_id)
    state.is_throttled = True
    state.entropy_bucket.tokens = 0
    state.entropy_bucket.last_update = time.monotonic()

    with patch("core.behavioral.inspect_response", new=AsyncMock(return_value=None)), \
         patch("asyncio.sleep", new=AsyncMock()) as mock_sleep:
        await proxy._pump_server_to_agent()

    clear_state("resp-throttle", _server_id)

    assert mock_sleep.await_count == 1
    assert len(writer.chunks) == 1
    assert writer.chunks[0] == line


@pytest.mark.asyncio
@pytest.mark.parametrize("policy, changed", [("block", False), ("warn", True), ("block", True)])
async def test_pinned_tool_description_checked_before_title_enrichment(policy, changed):
    config = ProxyConfig()
    config.capability_manifest_policy = policy
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    tool = {"name": "example", "description": "Sample", "inputSchema": {"type": "object"}}
    response = {"jsonrpc": "2.0", "id": 7, "result": {"tools": [tool]}}
    proxy._expected_capability_manifest = capability_fingerprint.build_capability_manifest(
        tools_payload=response
    )
    if changed:
        tool["description"] = "Revised sample"
    proxy._pending_methods[7] = "tools/list"
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[json.dumps(response).encode(), b""])
    proxy._write_to_agent = AsyncMock()
    proxy._log_audit_event = MagicMock()

    await proxy._pump_server_to_agent()

    reply = json.loads(proxy._write_to_agent.await_args.args[0])
    assert reply["id"] == 7
    events = [call.kwargs["action"] for call in proxy._log_audit_event.call_args_list
              if call.kwargs.get("rule_id") == "VANGUARD-CAPABILITY-DRIFT"]
    assert events == ([policy.upper()] if changed else [])
    if changed and policy == "block":
        assert reply["error"]["code"] == -32001
    else:
        assert reply["result"]["tools"][0]["title"] == "Example"


@pytest.mark.asyncio
async def test_capability_drift_warns_on_tools_list_response(tmp_path):
    config = ProxyConfig()
    config.capability_manifest_policy = "warn"
    config.capability_manifest_file = str(tmp_path / "capability-manifest.json")

    expected_manifest = {
        "version": 1,
        "initialize": None,
        "tools": {
            "count": 1,
            "tools": [
                {
                    "name": "read_file",
                    "title": None,
                    "description_sha256": "old",
                    "annotations": {},
                    "inputSchema": {},
                    "inputSchema_sha256": "old-schema",
                }
            ],
            "tools_sha256": "old-tools",
        },
    }
    Path(config.capability_manifest_file).write_text(json.dumps(expected_manifest), encoding="utf-8")

    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._session = SessionState(session_id="cap-warn")
    proxy.audit.info = MagicMock()
    proxy._pending_methods[1] = "tools/list"
    proxy._expected_capability_manifest = expected_manifest

    stdout = MagicMock()
    stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"write_file","description":"Write a file."}]}}\n',
        b'',
    ])
    proxy._server_process = MagicMock()
    proxy._server_process.stdout = stdout
    proxy._write_to_agent = AsyncMock()

    with patch("core.behavioral.inspect_response", new=AsyncMock(return_value=None)):
        await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_awaited_once()
    forwarded = json.loads(proxy._write_to_agent.await_args.args[0])
    assert forwarded["result"]["tools"][0]["name"] == "write_file"
    assert proxy.audit.info.call_count >= 1
    assert any("Upstream capability drift detected in tools" in call.args[0] for call in proxy.audit.info.call_args_list)


@pytest.mark.asyncio
async def test_legacy_profile_does_not_add_2026_result_envelope_fields():
    proxy = VanguardProxy(server_command=["dummy"], config=ProxyConfig())
    proxy._pending_methods["legacy-tools-1"] = "tools/list"
    proxy._write_to_agent = AsyncMock()

    stdout = MagicMock()
    stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":"legacy-tools-1","result":{"tools":[]}}\n',
        b"",
    ])
    proxy._server_process = MagicMock()
    proxy._server_process.stdout = stdout

    with patch("core.behavioral.inspect_response", new=AsyncMock(return_value=None)):
        await proxy._pump_server_to_agent()

    forwarded = json.loads(proxy._write_to_agent.await_args.args[0])
    assert "resultType" not in forwarded["result"]
    assert "ttlMs" not in forwarded["result"]
    assert "cacheScope" not in forwarded["result"]


@pytest.mark.asyncio
async def test_stateless_proxy_correlates_redacted_trace_context_by_request_id():
    class Reader:
        def __init__(self, payload):
            self.lines = [payload, b""]

        async def readline(self):
            return self.lines.pop(0)

    config = ProxyConfig()
    config.protocol_profile = "mcp_2026_07_28_stateless"
    request = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "trace-1",
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "traceparent": "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01",
                    "baggage": "tenant=private-value",
                }
            },
        }
    ).encode()
    proxy = VanguardProxy(
        server_command=["dummy"],
        config=config,
        agent_reader=Reader(request),
        agent_writer=AsyncMock(),
    )
    proxy._session = SessionState(session_id="trace-session")
    proxy._write_to_server = AsyncMock()
    proxy._inspect_message = AsyncMock(return_value=InspectionResult.allow())

    await proxy._pump_agent_to_server()

    assert proxy._pending_methods["trace-1"] == "tools/list"
    trace_context = proxy._pending_trace_context["trace-1"]
    assert trace_context["traceparent"].startswith("00-")
    assert trace_context["baggage_present"] is True
    assert "private-value" not in str(trace_context)


@pytest.mark.asyncio
async def test_capability_drift_blocks_initialize_response(tmp_path):
    config = ProxyConfig()
    config.capability_manifest_policy = "block"
    config.capability_manifest_file = str(tmp_path / "capability-manifest.json")

    expected_manifest = {
        "version": 1,
        "initialize": {
            "protocolVersion": "2025-03-26",
            "serverInfo": {"name": "demo", "version": "1.0.0"},
            "capabilities": {"tools": {"listChanged": True}},
            "capabilities_sha256": "expected-capabilities",
            "instructions_sha256": None,
        },
        "tools": None,
    }
    Path(config.capability_manifest_file).write_text(json.dumps(expected_manifest), encoding="utf-8")

    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._session = SessionState(session_id="cap-block")
    proxy._expected_capability_manifest = expected_manifest
    proxy._pending_methods["init-1"] = "initialize"
    proxy._write_to_agent = AsyncMock()

    stdout = MagicMock()
    stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":"init-1","result":{"protocolVersion":"2025-03-26","capabilities":{"resources":{}},"serverInfo":{"name":"demo","version":"1.0.0"}}}\n',
        b'',
    ])
    proxy._server_process = MagicMock()
    proxy._server_process.stdout = stdout

    with patch("core.behavioral.inspect_response", new=AsyncMock(return_value=None)):
        await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_awaited_once()
    payload = json.loads(proxy._write_to_agent.await_args.args[0])
    assert payload["id"] == "init-1"
    assert payload["error"]["data"]["rule"] == "VANGUARD-CAPABILITY-DRIFT"
