import json

from core.models import AuditEvent
from core.proxy import ProxyConfig
from core.dashboard import parse_log_line


def test_default_audit_format_is_structured_json(monkeypatch):
    monkeypatch.delenv("VANGUARD_AUDIT_FORMAT", raising=False)
    assert ProxyConfig().audit_format == "json"

    event = AuditEvent(
        session_id="12345678-90ab-cdef-1234-567890abcdef",
        direction="agent→server",
        action="BLOCK",
        tool_name="custom\n[ALLOW]",
        blocked_reason="Policy denied\r\n[ALLOW]",
    )
    line = event.to_log_line()
    assert "\n" not in line and "\r" not in line
    payload = json.loads(line)
    assert payload["tool_name"] == "custom\n[ALLOW]"
    assert payload["blocked_reason"] == "Policy denied\r\n[ALLOW]"

    dashboard_item = parse_log_line(line)
    assert dashboard_item is not None
    assert dashboard_item.action == "BLOCK"
    assert dashboard_item.tool_name == "custom\n[ALLOW]"


def test_legacy_text_audit_format_stays_one_physical_line():
    event = AuditEvent(
        session_id="session\n[ALLOW]",
        direction="agent→server\n[ALLOW]",
        action="BLOCK",
        tool_name="custom\n[ALLOW]\u2028[ALLOW]",
        blocked_reason="Policy denied\r\n[ALLOW]",
    )

    line = event.to_log_line(format="text")
    assert len(line.splitlines()) == 1
    assert "\n" not in line
    assert "\r" not in line
    assert "\u2028" not in line
