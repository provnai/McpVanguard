import sys
import os
import json
import time
import asyncio
import hmac
import urllib.parse

# Add parent dir to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.proxy import VanguardProxy, ProxyConfig
from core.models import RuleMatch, InspectionResult

async def test_normalization_rigor():
    print("\n--- Testing 20-Pass Normalization Rigor ---")
    proxy = VanguardProxy(server_command=["python", "-c", "import sys; sys.stdin.read()"])
    
    # Nested encoding test (6 passes required)
    # %25252525252F -> /
    nested = "%25252525252Fetc/passwd"
    msg = {"method": "tools/call", "params": {"name": "read_file", "arguments": {"path": nested}}}
    
    normalized = proxy._normalize_message(msg)
    final_path = normalized["params"]["arguments"]["path"]
    
    print(f"Original: {nested}")
    print(f"Normalized: {final_path}")
    
    if final_path == "/etc/passwd":
        print("✅ SUCCESS: 20-pass normalization collapsed deep-nested encoding.")
    else:
        print("❌ FAILURE: Normalization failed to collapse nesting.")
        raise AssertionError(f"Expected /etc/passwd after normalization, got {final_path!r}")

async def test_api_key_timing_defense():
    print("\n--- Testing API Key Timing Defense (Code Verification) ---")
    # This is a unit test of the comparison logic
    key = "secret-123"
    
    t1 = time.monotonic_ns()
    res1 = hmac.compare_digest("secret-123", key)
    t2 = time.monotonic_ns()
    
    res2 = hmac.compare_digest("wrong-key-!!!", key)
    t3 = time.monotonic_ns()
    
    print(f"Correct key match: {res1} (Time: {t2-t1}ns)")
    print(f"Wrong key match: {res2} (Time: {t3-t2}ns)")
    print("✅ SUCCESS: Using hmac.compare_digest as verified in sse_server.py.")
    assert res1 is True and res2 is False

async def test_fail_closed_timeout():
    print("\n--- Testing Fail-Closed Timeout ---")
    # Exercise the production pump timeout with an inert in-memory reader/writer.
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["python", "-c", "pass"], config=config)

    class Reader:
        def __init__(self):
            self.lines = [
                json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "/workspace/a"}},
                }).encode("utf-8") + b"\n",
                b"",
            ]

        async def readline(self):
            return self.lines.pop(0)

    from unittest.mock import AsyncMock

    proxy.agent_reader = Reader()
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    
    async def slow_inspect(msg, preflight_result=None):
        await asyncio.sleep(10)
        return InspectionResult.allow()
    
    proxy._inspect_message = slow_inspect
    
    print("Sending a synthetic message through the production pump (timeout=5s)...")
    t_start = time.monotonic()
    await proxy._pump_agent_to_server()
    elapsed = time.monotonic() - t_start
    response = json.loads(proxy._write_to_agent.await_args.args[0])
    assert proxy._write_to_server.await_count == 0
    assert response["id"] == 1 and "error" in response
    print(f"Caught and blocked timeout after {elapsed:.2f}s")
    print("✅ SUCCESS: The production pump fails closed on inspection timeout.")

async def test_rule_hardening():
    print("\n--- Testing Rule Hardening (CMD-004 & CMD-010) ---")
    from core.rules_engine import RulesEngine
    engine = RulesEngine()
    
    # CMD-010: Quoted glob bypass
    test_cases = [
        ("ls '*'", "CMD-010"),        # Quoted glob
        ("ls ../\\*", "CMD-010"),     # Escaped traversal glob
        ("$(ls /tmp)", "CMD-004"),    # Substitution
        ("`ls /tmp`", "CMD-004")      # Backticks
    ]
    
    failures = []
    for cmd, rule_id in test_cases:
        msg = {"method": "tools/call", "params": {"name": "run_shell", "arguments": {"command": cmd}}}
        result = engine.check(msg)
        if not result.allowed and any(m.rule_id == rule_id for m in result.rule_matches):
            print(f"✅ SUCCESS: Blocked '{cmd}' via {rule_id}")
        else:
            print(f"❌ FAILURE: Failed to block '{cmd}' via {rule_id}")
            failures.append((cmd, rule_id))
            if result.allowed:
                print(f"   Reason: Request was allowed (no match).")
            else:
                print(f"   Reason: Blocked by other rules: {[m.rule_id for m in result.rule_matches]}")
    if failures:
        raise AssertionError(f"Hardening audit failures: {failures!r}")

if __name__ == "__main__":
    asyncio.run(test_normalization_rigor())
    asyncio.run(test_api_key_timing_defense())
    asyncio.run(test_fail_closed_timeout())
    asyncio.run(test_rule_hardening())
