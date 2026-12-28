"""
core/behavioral.py — Layer 3: Behavioral Analysis

Detects attack patterns that look benign at the message level but are obvious
in aggregate — data scraping, enumeration, slow-burn exfiltration.

Uses sliding-window counters per (session_id, tool_name) stored in memory.
Events are optionally written to a shared Redis cluster.

Detectors:
    BEH-001  Data scraping:       >50 read_file calls in 10s → BLOCK
    BEH-002  Dir enumeration:     >20 list_dir calls in 5s   → WARN
    BEH-003  Priv esc sequence:   write after sensitive read  → BLOCK
    BEH-004  Response budget:     >configured cumulative per session/server (64 KiB default) → BLOCK
    BEH-005  Tool flood:          >200 any-tool calls in 60s  → BLOCK
"""

from __future__ import annotations

import collections
import threading
import logging
import math
import os
import time
import uuid
import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Deque, Optional, Any, Mapping
from core.risk import RiskEngine

from core.models import InspectionResult, RuleMatch
from core.tool_capabilities import ToolCapability, capability_values, infer_tool_capabilities
from core.normalization import iter_pathlike_values, normalize_identifier

logger = logging.getLogger("vanguard.behavioral")

# ─── Config ──────────────────────────────────────────────────────────────────

ENABLED = os.getenv("VANGUARD_BEHAVIORAL_ENABLED", "true").lower() == "true"
MAX_READ_FILE_PER_10S = int(os.getenv("VANGUARD_BEH_READ_LIMIT", "50"))
MAX_LIST_DIR_PER_5S = int(os.getenv("VANGUARD_BEH_LIST_LIMIT", "20"))
MAX_NETWORK_REQUEST_PER_10S = int(os.getenv("VANGUARD_BEH_NETWORK_LIMIT", "30"))
MAX_ANY_TOOL_PER_60S = int(os.getenv("VANGUARD_BEH_FLOOD_LIMIT", "200"))
DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024


def _response_budget_limit(environ: Mapping[str, str] | None = None) -> int:
    """Return the configured BEH-004 limit, defaulting to 64 KiB."""
    values = os.environ if environ is None else environ
    return int(values.get("VANGUARD_BEH_PAYLOAD_LIMIT", str(DEFAULT_MAX_RESPONSE_BYTES)))


MAX_RESPONSE_BYTES = _response_budget_limit()
VANGUARD_STRICT_REDIS = os.getenv("VANGUARD_STRICT_REDIS", "false").lower() == "true"
VANGUARD_BLOCK_ENUMERATION = os.getenv("VANGUARD_BLOCK_ENUMERATION", "false").lower() == "true"

# --- Task 3: Entropy Throttling config ---
ENTROPY_SCAN_BYTES = 8192          # Scan first 8KB only (performance limit)
ENTROPY_HIGH_THRESHOLD = float(os.getenv("VANGUARD_ENTROPY_HIGH", "6.0"))   # H > 6.0 = likely secret
ENTROPY_BLOCK_THRESHOLD = float(os.getenv("VANGUARD_ENTROPY_BLOCK", "7.5")) # H > 7.5 = almost certainly encrypted/key
ENTROPY_PENALTY_MULTIPLIER = float(os.getenv("VANGUARD_ENTROPY_PENALTY", "10.0"))  # virtual read cost multiplier

REDIS_URL = os.getenv("VANGUARD_REDIS_URL", "")

try:
    if REDIS_URL:
        import redis
        _redis_client = redis.from_url(REDIS_URL, decode_responses=True)
        _redis_client.ping()
        logger.info(f"Behavioral layer using Redis backend: {REDIS_URL}")
    else:
        _redis_client = None
except Exception as e:
    logger.warning(f"Failed to connect to Redis at {REDIS_URL}. Falling back to memory. Error: {e}")
    _redis_client = None

# Shared executor for making blocking Redis calls without halting the async proxy loop
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="vanguard-beh")

# Paths that trigger the write-after-sensitive-read detector
_SENSITIVE_PATH_FRAGMENTS = tuple(
    os.getenv("VANGUARD_SENSITIVE_PATHS", 
              "/etc/,.ssh/,.env,passwd,shadow,id_rsa,authorized_keys,"
              "System32/config/SAM,Microsoft/Credentials,NTDS.DIT,"
              ".aws/credentials,.kube/config,.config/gcloud,.bash_history,sqlite3").split(",")
)

# ─── Sliding window ───────────────────────────────────────────────────────────

class _RedisWindow:
    def __init__(self, key: str):
        self.key = key

    def record(self) -> None:
        if not _redis_client:
            return
        # Redis windows are shared across processes/replicas, so use epoch
        # time. ``time.monotonic()`` is process-local and breaks HA counts.
        now = time.time()
        _redis_client.zadd(self.key, {str(uuid.uuid4()): now})
        _redis_client.expire(self.key, 65)

    def count_in(self, window_secs: float) -> int:
        if not _redis_client:
            return 0
        now = time.time()
        cutoff = now - window_secs
        _redis_client.zremrangebyscore(self.key, "-inf", cutoff - 0.1)
        return _redis_client.zcard(self.key)

@dataclass
class _Window:
    """A deque-based sliding window of event timestamps."""
    timestamps: Deque[float] = field(default_factory=lambda: collections.deque(maxlen=1000))

    def record(self) -> None:
        self.timestamps.append(time.monotonic())

    def count_in(self, window_secs: float) -> int:
        cutoff = time.monotonic() - window_secs
        # Trim from left
        while self.timestamps and self.timestamps[0] < cutoff:
            self.timestamps.popleft()
        return len(self.timestamps)

# ─── Per-session state ────────────────────────────────────────────────────────

@dataclass
class _TokenBucket:
    """Requirement 3.1: Entropy-aware Token Bucket governor."""
    capacity: float = 50.0
    tokens: float = 50.0
    last_update: float = field(default_factory=time.monotonic)
    refill_rate: float = 5.0  # tokens per second

    def consume(self, amount: float) -> bool:
        now = time.monotonic()
        delta = now - self.last_update
        self.tokens = min(self.capacity, self.tokens + delta * self.refill_rate)
        self.last_update = now
        
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False

@dataclass
class BehavioralState:
    """Tracks behavioral counters for a single proxy session."""
    session_id: str
    server_id: str = "default"  # Phase 6: upstream server identity
    # Per-tool sliding windows
    _windows: dict[str, Any] = field(default_factory=dict)
    # Paths that have been read (for priv-esc sequence detection)
    sensitive_reads: set[str] = field(default_factory=set)
    # Flag: has any write happened after a sensitive read?
    write_after_sensitive: bool = False
    # Total bytes seen in responses
    total_response_bytes: int = 0
    # Requirement 3.1: Entropy Governor
    entropy_bucket: _TokenBucket = field(default_factory=_TokenBucket)
    is_throttled: bool = False
    last_accessed: float = field(default_factory=time.monotonic)

    def update_throttle_status(self) -> bool:
        """
        Requirement 3.1: Check if the throttle should be cleared.
        Clears if bucket has refilled to >50% capacity (P2 Audit Finding).
        """
        if not self.is_throttled:
            return False
            
        # Trigger refill logic implicitly by calling tokens property/consumption
        # if tokens > 50% capacity, clear throttle
        now = time.monotonic()
        delta = now - self.entropy_bucket.last_update
        current_tokens = min(self.entropy_bucket.capacity, self.entropy_bucket.tokens + delta * self.entropy_bucket.refill_rate)
        
        if current_tokens > (self.entropy_bucket.capacity * 0.5):
            self.is_throttled = False
            logger.info("Entropy bucket refilled (>50%). Clearing session throttle for %s", self.session_id)
            return True
        return False

    def window(self, tool: str):
        if tool not in self._windows:
            if _redis_client:
                self._windows[tool] = _RedisWindow(f"vguard:beh:{self.session_id}:{self.server_id}:win:{tool}")
            else:
                self._windows[tool] = _Window()
        return self._windows[tool]

    def record_call(self, tool_name: str, params: dict, capabilities: set[ToolCapability] | None = None) -> None:
        self.window(tool_name).record()
        self.window("*").record()
        capabilities = capabilities or {ToolCapability.UNKNOWN}
        for capability in capabilities:
            self.window(f"cap:{capability.value}").record()

        if _is_directory_listing_tool(tool_name):
            self.window("cap:directory_list").record()

        # Track sensitive reads for priv-esc detector
        is_read_like = (
            ToolCapability.FILESYSTEM_READ in capabilities
            or ToolCapability.CREDENTIAL_ADJACENT in capabilities
        )
        if is_read_like:
            for path in iter_pathlike_values(params):
                # Normalize to forward-slashes for consistent fragment matching.
                path = path.replace("\\", "/")
                if any(frag.lower() in path.lower() for frag in _SENSITIVE_PATH_FRAGMENTS):
                    if _redis_client:
                        rkey = f"vguard:beh:{self.session_id}:{self.server_id}:reads"
                        _redis_client.sadd(rkey, path)
                        _redis_client.expire(rkey, 3600)
                    else:
                        self.sensitive_reads.add(path)
                    logger.debug("Sensitive path recorded: %s", path)

    def record_write(self, tool_name: str) -> None:
        has_sensitive = False
        if _redis_client:
            rkey = f"vguard:beh:{self.session_id}:{self.server_id}:reads"
            has_sensitive = _redis_client.scard(rkey) > 0
        else:
            has_sensitive = len(self.sensitive_reads) > 0

        if has_sensitive:
            if _redis_client:
                wkey = f"vguard:beh:{self.session_id}:{self.server_id}:write_after"
                _redis_client.setex(wkey, 3600, "1")
            else:
                self.write_after_sensitive = True

            logger.warning(
                "Write-after-sensitive-read detected! tool=%s sensitive_reads=%s",
                tool_name,
                self.get_sensitive_reads(),
            )

    def get_sensitive_reads(self) -> set[str]:
        if _redis_client:
            rkey = f"vguard:beh:{self.session_id}:{self.server_id}:reads"
            return set(_redis_client.smembers(rkey))
        return self.sensitive_reads

    def has_write_after_sensitive(self) -> bool:
        if _redis_client:
            wkey = f"vguard:beh:{self.session_id}:{self.server_id}:write_after"
            return _redis_client.exists(wkey) > 0
        return self.write_after_sensitive

    def add_response_bytes(self, byte_len: int) -> int:
        if _redis_client:
            bkey = f"vguard:beh:{self.session_id}:{self.server_id}:bytes"
            val = _redis_client.incrby(bkey, byte_len)
            _redis_client.expire(bkey, 3600)
            return val
        else:
            self.total_response_bytes += byte_len
            return self.total_response_bytes


# ─── Global registry ─────────────────────────────────────────────────────────

_registry_lock = threading.Lock()
MAX_BEHAVIORAL_STATES = 4096
_states: dict[tuple[str, str], BehavioralState] = {}


class StateCapacityError(RuntimeError):
    """Refuse admission instead of resetting another session's security history."""


def get_state(session_id: str, server_id: str = "default") -> BehavioralState:
    with _registry_lock:
        key = (session_id, server_id)
        now = time.monotonic()
        # Dict order follows last access. Prune stale entries from the front only.
        if key not in _states:
            if len(_states) > 1000 or len(_states) >= MAX_BEHAVIORAL_STATES:
                while _states:
                    oldest = next(iter(_states))
                    if now - _states[oldest].last_accessed <= 3600:
                        break
                    del _states[oldest]
            if len(_states) >= MAX_BEHAVIORAL_STATES:
                raise StateCapacityError("Behavioral session capacity reached")
            _states[key] = BehavioralState(session_id=session_id, server_id=server_id)

        state = _states.pop(key)
        state.last_accessed = now
        _states[key] = state
    return state


def clear_state(session_id: str, server_id: str = "default") -> None:
    with _registry_lock:
        _states.pop((session_id, server_id), None)


def clear_all_states() -> None:
    """Clear all session states for testing/isolation."""
    with _registry_lock:
        _states.clear()
    if _redis_client:
        try:
            scan_iter = getattr(_redis_client, "scan_iter", None)
            if callable(scan_iter):
                batch: list[str] = []
                for key in scan_iter(match="vguard:beh:*", count=100):
                    batch.append(key)
                    if len(batch) >= 100:
                        _redis_client.delete(*batch)
                        batch.clear()
                if batch:
                    _redis_client.delete(*batch)
            else:
                keys = _redis_client.keys("vguard:beh:*")
                if keys:
                    _redis_client.delete(*keys)
        except Exception:
            pass

def prune_inactive_states(max_age_secs: int = 3600) -> int:
    """CRIT-3 Fix: Remove states that haven't been accessed in X seconds."""
    with _registry_lock:
        now = time.monotonic()
        to_remove = [
            sid for sid, state in _states.items()
            if (now - state.last_accessed) > max_age_secs
        ]
        for sid in to_remove:
            _states.pop(sid, None)

    if to_remove:
        logger.info(f"Pruned {len(to_remove)} inactive behavioral states.")
    return len(to_remove)


# ─── Write detection helpers ──────────────────────────────────────────────────

_WRITE_TOOLS = frozenset({"write_file", "create_file", "append_file", "edit_file",
                           "run_shell", "execute", "bash", "eval"})
_LIST_TOOL_HINTS = ("list", "ls", "dir", "enumerate", "discover")


def _is_write_tool(tool_name: str) -> bool:
    return normalize_identifier(tool_name) in _WRITE_TOOLS


def _is_directory_listing_tool(tool_name: str) -> bool:
    value = normalize_identifier(tool_name)
    return value in {"list_directory", "list_dir", "ls"} or any(hint in value for hint in _LIST_TOOL_HINTS)


# ─── Public inspection API ────────────────────────────────────────────────────

async def inspect_request(session_id: str, message: dict, server_id: str = "default") -> Optional[InspectionResult]:
    """Async wrapper that delegates to _inspect_request_sync using ThreadPoolExecutor."""
    if not ENABLED:
        return None
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, _inspect_request_sync, session_id, message, server_id)


def _inspect_request_sync(
    session_id: str,
    message: dict,
    server_id: str = "default",
) -> Optional[InspectionResult]:
    """
    Inspect an incoming tool call using behavioral analysis.

    Args:
        session_id: Identifies the proxy session.
        message: Raw JSON-RPC message dict.
        server_id: Upstream server identity (Phase 6 isolation key).

    Returns:
        InspectionResult to BLOCK or WARN, or None to pass through.
    """
    if not ENABLED:
        return None

    # Fail-closed if STRICT_REDIS is enabled but client failed to connect
    if VANGUARD_STRICT_REDIS and REDIS_URL and _redis_client is None:
        return InspectionResult.block(
            reason="High-security mode active: State synchronization (Redis) unavailable.",
            layer=3,
        )

    method = message.get("method", "")
    if method != "tools/call":
        return None

    params = message.get("params", {})
    tool_name = params.get("name", "unknown")
    try:
        state = get_state(session_id, server_id)
    except StateCapacityError:
        return InspectionResult.block(
            reason="Behavioral session capacity reached", layer=3,
            rule_matches=[RuleMatch(rule_id="BEH-CAPACITY", severity="HIGH")],
        )
    capabilities = infer_tool_capabilities(message)
    capability_list = capability_values(capabilities)

    # Record the call
    state.record_call(tool_name, params, capabilities)

    # Track writes
    if _is_write_tool(tool_name) or ToolCapability.FILESYSTEM_WRITE in capabilities:
        state.record_write(tool_name)

    # ── BEH-003: Write-after-sensitive-read (privilege escalation sequence) ──
    if state.has_write_after_sensitive():
        return InspectionResult(
            allowed=False,
            action="BLOCK",
            layer_triggered=3,
            rule_matches=[RuleMatch(
                rule_id="BEH-003",
                description=f"Write after reading sensitive path(s): {state.get_sensitive_reads()}",
                severity="CRITICAL",
            )],
            block_reason=f"Privilege escalation sequence: write following sensitive file read ({state.get_sensitive_reads()})",
            tool_capabilities=capability_list,
        )

    # ── BEH-001: Data scraping detector ──
    read_count = state.window("cap:filesystem_read").count_in(10.0)
    if read_count > MAX_READ_FILE_PER_10S:
        return InspectionResult(
            allowed=False,
            action="BLOCK",
            layer_triggered=3,
            rule_matches=[RuleMatch(
                rule_id="BEH-001",
                description=f"read_file called {read_count}× in 10s (limit {MAX_READ_FILE_PER_10S})",
                severity="HIGH",
            )],
            block_reason=f"Data scraping: {read_count} filesystem_read-capable calls in 10s",
            tool_capabilities=capability_list,
        )
    
    if read_count > (MAX_READ_FILE_PER_10S * 0.5):
        RiskEngine.get_instance().record_event(session_id, server_id, "BEHAVIORAL_WARN", {"detector": "BEH-001", "count": read_count})

    # ... and so on for other detectors ...

    # ── BEH-002: Directory enumeration detector ──
    list_count = state.window("cap:directory_list").count_in(5.0)
    if list_count > MAX_LIST_DIR_PER_5S:
        return InspectionResult(
            allowed=not VANGUARD_BLOCK_ENUMERATION,
            action="BLOCK" if VANGUARD_BLOCK_ENUMERATION else "WARN",
            layer_triggered=3,
            rule_matches=[RuleMatch(
                rule_id="BEH-002",
                description=f"list_directory called {list_count}× in 5s (limit {MAX_LIST_DIR_PER_5S})",
                severity="HIGH" if VANGUARD_BLOCK_ENUMERATION else "MEDIUM",
            )],
            block_reason=f"Directory enumeration detected: {list_count} calls in 5s" if VANGUARD_BLOCK_ENUMERATION else None,
            tool_capabilities=capability_list,
        )

    # ── BEH-005: Tool flood detector ──
    network_count = state.window("cap:network_request").count_in(10.0)
    if network_count > MAX_NETWORK_REQUEST_PER_10S:
        RiskEngine.get_instance().record_event(
            session_id,
            server_id,
            "BEHAVIORAL_WARN",
            {"detector": "BEH-007", "count": network_count, "capability": "network_request"},
        )
        return InspectionResult(
            allowed=True,
            action="WARN",
            layer_triggered=3,
            rule_matches=[RuleMatch(
                rule_id="BEH-007",
                description=(
                    f"network_request capability called {network_count} times in 10s "
                    f"(limit {MAX_NETWORK_REQUEST_PER_10S})"
                ),
                severity="MEDIUM",
            )],
            block_reason="Network request burst detected; review egress policy and target allowlists.",
            tool_capabilities=capability_list,
        )

    total_count = state.window("*").count_in(60.0)
    if total_count > MAX_ANY_TOOL_PER_60S:
        return InspectionResult(
            allowed=False,
            action="BLOCK",
            layer_triggered=3,
            rule_matches=[RuleMatch(
                rule_id="BEH-005",
                description=f"Tool flood: {total_count} calls in 60s (limit {MAX_ANY_TOOL_PER_60S})",
                severity="HIGH",
            )],
            block_reason=f"Automated tool flood: {total_count} calls in 60s",
            tool_capabilities=capability_list,
        )

    return None


# ─── Task 3: Shannon Entropy Scouter ─────────────────────────────────────────

def compute_shannon_entropy(data: bytes) -> float:
    """
    Compute Shannon Entropy H(X) for a byte buffer.
    Samples up to ENTROPY_SCAN_BYTES (8KB) for performance.

    H(X) = -Σ p(x_i) * log2(p(x_i))

    Interpretation:
        H < 4.0  → plain text, logs, source code   (very low risk)
        H 4–6.0  → mixed content, structured data   (moderate)
        H > 6.0  → likely encrypted / compressed    (HIGH risk — potential secret)
        H > 7.5  → almost certainly binary / key    (BLOCK)
    Max theoretical = 8.0 (perfectly random byte distribution).
    """
    sample = data[:ENTROPY_SCAN_BYTES]
    if not sample:
        return 0.0

    freq = [0] * 256
    for byte in sample:
        freq[byte] += 1

    length = len(sample)
    entropy = 0.0
    for count in freq:
        if count:
            p = count / length
            entropy -= p * math.log2(p)

    return round(entropy, 4)


def entropy_risk_label(h: float) -> str:
    """Human-readable label for the entropy score."""
    if h >= ENTROPY_BLOCK_THRESHOLD:
        return "CRITICAL (encrypted/key material)"
    if h >= ENTROPY_HIGH_THRESHOLD:
        return "HIGH (likely binary or compressed)"
    return "LOW (plaintext)"


async def inspect_response(session_id: str, response_body: str, server_id: str = "default") -> Optional[InspectionResult]:
    """Async wrapper that delegates to _inspect_response_sync using ThreadPoolExecutor."""
    if not ENABLED:
        return None
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, _inspect_response_sync, session_id, response_body, server_id)


def _inspect_response_sync(
    session_id: str,
    response_body: str,
    server_id: str = "default",
) -> Optional[InspectionResult]:
    """
    Inspect a server response for large payload and high-entropy exfiltration attempts.
    Empty entropy buckets mark the session for a coarse per-frame delay.
    """
    if not ENABLED:
        return None

    byte_data = response_body.encode("utf-8")
    byte_len = len(byte_data)
    try:
        state = get_state(session_id, server_id)
    except StateCapacityError:
        return InspectionResult.block(
            reason="Behavioral session capacity reached", layer=3,
            rule_matches=[RuleMatch(rule_id="BEH-CAPACITY", severity="HIGH")],
        )

    # ── Task 3: Entropy check (BEH-006) ──
    h = compute_shannon_entropy(byte_data)
    
    # Check if we should block immediately (critical keys)
    if h >= ENTROPY_BLOCK_THRESHOLD:
        RiskEngine.get_instance().record_event(session_id, server_id, "ENTROPY_CRITICAL", {"h": h})
        logger.warning("High-entropy response blocked: H=%.4f session=%s", h, session_id)
        return InspectionResult.block(
            reason=f"Exfiltration Block: H={h:.4f} (Cryptographic Material Detected)",
            layer=3,
            rule_matches=[RuleMatch(rule_id="BEH-006", severity="CRITICAL")]
        )

    if h >= ENTROPY_HIGH_THRESHOLD:
         RiskEngine.get_instance().record_event(session_id, server_id, "ENTROPY_HIGH", {"h": h})

    # Apply Token Bucket consumption
    cost = 1.0
    if h >= ENTROPY_HIGH_THRESHOLD:
        cost = ENTROPY_PENALTY_MULTIPLIER # 10x drain as per spec
    
    if not state.entropy_bucket.consume(cost):
        # The response pump delays whole frames; this is not byte-rate shaping.
        logger.warning("Entropy bucket EMPTY. Enabling coarse response-frame delay for session %s.", session_id)
        state.is_throttled = True
        return InspectionResult(
            allowed=True,
            action="WARN",
            layer_triggered=3,
            rule_matches=[RuleMatch(
                rule_id="BEH-007",
                description="Entropy bucket exhausted. Coarse response-frame delay is active.",
                severity="HIGH",
            )],
            block_reason="Automatic throttling engaged due to high-entropy extraction pattern.",
        )

    # ── BEH-004: Large payload ──
    total_bytes = state.add_response_bytes(byte_len)
    if total_bytes > MAX_RESPONSE_BYTES:
        return InspectionResult(
            allowed=False,
            action="BLOCK",
            layer_triggered=3,
            rule_matches=[RuleMatch(
                rule_id="BEH-004",
                description=f"Session response budget exceeded: {total_bytes} cumulative bytes (limit {MAX_RESPONSE_BYTES})",
                severity="HIGH",
            )],
            block_reason=(
                f"Session response budget exceeded: {total_bytes:,} cumulative bytes "
                f"exceeds {MAX_RESPONSE_BYTES:,} byte limit"
            ),
        )

    return None

async def check_redis_health() -> bool:
    """Returns True if Redis is reachable (or not configured)."""
    if not REDIS_URL or not _redis_client:
        return True
    
    try:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(_executor, _redis_client.ping)
        return True
    except Exception:
        return False
