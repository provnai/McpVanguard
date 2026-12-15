"""
core/rules_engine.py
Layer 1: Static signature-based rule engine.
Loads YAML rule files from rules/ and matches against every MCP tool call.
"""

from __future__ import annotations
import hashlib
import ipaddress
import posixpath
import json
import re as stdlib_re
import time
import logging
import threading
import urllib.parse
from pathlib import Path
from typing import Optional, Any
import os
import yaml
from importlib import resources as importlib_resources

from core.models import InspectionResult, RuleMatch, RuleAction, RuleSeverity, SafeZone
from core.jail import check_path_jail
from core import safe_regex
from core.normalization import PATH_LIKE_KEYS, normalize_field_key, normalize_tool_name
from core import signing

logger = logging.getLogger(__name__)
_REPEATED_CHAR_BACKREF = stdlib_re.compile(r"^\(\.\)\\1\{(\d+),\}$")
_RECURSIVE_MATCH_RULE_FILES = {
    "commands.yaml",
    "filesystem.yaml",
    "network.yaml",
    "privilege.yaml",
    "strict_overlay.yaml",
}
_PATH_LIKE_KEYS = PATH_LIKE_KEYS
_COMMAND_LIKE_KEYS = {
    "command",
    "cmd",
    "shell",
    "script",
    "code",
    "args",
    "argv",
    "exec",
    "execute",
    "executable",
}
_URL_LIKE_KEYS = {
    "url",
    "uri",
    "endpoint",
    "host",
    "hostname",
    "target",
    "address",
    "proxy",
    "webhook",
}
_SAFE_ZONE_TOOL_GROUPS = {
    # The official filesystem server has retained read_file as a deprecated
    # alias while exposing these current read/metadata tools.
    "read_file": {
        "read_file",
        "read_text_file",
        "read_media_file",
        "read_multiple_files",
        "get_file_info",
    },
    "write_file": {
        "write_file",
        "append_file",
        "edit_file",
        "create_directory",
    },
    "list_directory": {
        "list_directory",
        "list_directory_with_sizes",
        "directory_tree",
        "search_files",
        "list_allowed_directories",
    },
}
_SAFE_ZONE_TOOL_GROUP_BY_NAME = {
    name: policy_name
    for policy_name, names in _SAFE_ZONE_TOOL_GROUPS.items()
    for name in names
}


def _safe_zone_tool_identity(value: Any) -> str:
    """Return the exact Safe Zone name after stripping a namespace prefix.

    Tool names remain opaque for other policy layers. This lets fs__read_file
    and filesystem.read_file use a configured read_file zone without merging
    distinct tools' permissions.
    """
    normalized = normalize_tool_name(value)
    return normalized.rsplit("__", 1)[-1].rsplit(".", 1)[-1]


def _safe_zone_policy_identity(value: Any) -> str:
    """Return the fallback policy group for documented filesystem aliases."""
    identity = _safe_zone_tool_identity(value)
    return _SAFE_ZONE_TOOL_GROUP_BY_NAME.get(identity, identity)


def _safe_zone_prefixes_for_key(zone: SafeZone, key: str) -> list[str]:
    """Resolve path roots for a normalized argument key, falling back to the
    tool-wide roots only when that key has no explicit override.
    """
    for configured_key, prefixes in zone.allowed_prefixes_by_key.items():
        if normalize_field_key(configured_key).casefold() == key:
            return prefixes
    return zone.allowed_prefixes


_BUILTIN_CREDENTIAL_PATH_SEGMENTS = frozenset(
    {".ssh", ".aws", ".gnupg", ".kube", ".docker"}
)
_BUILTIN_CREDENTIAL_FILENAMES = frozenset({".netrc", ".npmrc"})


def _is_explicit_url(value: str) -> bool:
    """Return whether a string uses an explicit URI scheme separator."""
    candidate = value.strip()
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return False
    return bool(
        parsed.scheme
        and len(parsed.scheme) > 1
        and parsed.scheme.casefold() != "file"
        and parsed.netloc
        and "://" in candidate
    )


def _classify_builtin_sensitive_path(path: str) -> tuple[str, str] | None:
    """Apply a small built-in floor for common credential-store paths."""
    normalized = path.replace("\\", "/")
    while "//" in normalized:
        normalized = normalized.replace("//", "/")
    normalized = posixpath.normpath(normalized)
    segments = [segment.casefold() for segment in normalized.split("/") if segment]
    if not segments:
        return None

    basename = segments[-1]
    if any(segment in _BUILTIN_CREDENTIAL_PATH_SEGMENTS for segment in segments):
        return (
            "BLOCK",
            "Access to a recognized credential store is not permitted by the built-in path policy.",
        )
    if basename in _BUILTIN_CREDENTIAL_FILENAMES:
        return (
            "BLOCK",
            "Access to a recognized credential file is not permitted by the built-in path policy.",
        )
    if len(segments) >= 2 and segments[-2:] == ["gcloud", "application_default_credentials.json"]:
        return (
            "BLOCK",
            "Access to Google Cloud application credentials is not permitted by the built-in path policy.",
        )
    if (
        len(segments) >= 3
        and segments[-3:-1] == ["etc", "ssh"]
        and basename.startswith("ssh_host_")
        and basename.endswith("_key")
    ):
        return (
            "BLOCK",
            "Access to an SSH host private key is not permitted by the built-in path policy.",
        )
    return None


# ---------------------------------------------------------------------------
# Rule data class
# ---------------------------------------------------------------------------

class Rule:
    """A single loaded rule from a YAML file."""

    def __init__(self, data: dict, source_file: str):
        self.rule_id: str = data["id"]
        self.description: str = data.get("description", "")
        self.severity: str = data.get("severity", RuleSeverity.MEDIUM)
        self.action: str = data.get("action", RuleAction.BLOCK)
        self.message: str = data.get("message", f"Rule {self.rule_id} triggered")
        self.match_fields: list[str] = data.get("match_fields", ["params"])
        self.match_tools: list[str] = data.get("match_tools", [])
        self.source_file: str = source_file
        self.matcher: str = data.get("matcher", "regex")
        self.repeat_threshold: int = int(data.get("repeat_threshold", 200))
        self.recursive_match: bool = bool(
            data.get("recursive_match", source_file in _RECURSIVE_MATCH_RULE_FILES)
        )
        self.pattern: Optional[Any] = None

        if self.matcher == "mixed_script":
            return

        if self.matcher == "regex":
            pattern_str = data.get("pattern", "")
            if not isinstance(pattern_str, str) or not pattern_str:
                raise ValueError(f"Regex rule {self.rule_id} must provide a non-empty string pattern.")
            repeated_threshold = self._extract_repeated_character_threshold(pattern_str)
            if repeated_threshold is not None:
                self.matcher = "repeated_char_run"
                self.repeat_threshold = repeated_threshold
                return
            try:
                self.pattern = safe_regex.compile(pattern_str, safe_regex.IGNORECASE)
            except safe_regex.RegexCompileError as e:
                raise ValueError(f"Invalid regex in rule {self.rule_id}: {e}") from e

    def _safe_search(self, value: str) -> bool:
        """Search with RE2, whose matching time is linear in input length."""
        safe_value = value[:100000]

        if self.pattern is None:
            return False

        try:
            return self.pattern.search(safe_value) is not None
        except Exception as e:
            logger.error("Error in RE2 match for rule %s: %s", self.rule_id, e)
            return True  # FAIL-CLOSED: Block on unexpected errors

    def check(self, message: dict) -> Optional[RuleMatch]:
        """
        Check if this rule matches any field in the message.
        Returns a RuleMatch if triggered, None otherwise.
        """
        if self.match_tools:
            params = message.get("params")
            tool_name = str(params.get("name", "")) if isinstance(params, dict) else ""
            if normalize_tool_name(tool_name) not in {normalize_tool_name(name) for name in self.match_tools}:
                return None

        for field_path, value in self._candidate_values(message):
            if value is None:
                continue
            str_value = self._stringify_for_match(value)
            matched = False
            if self.matcher == "repeated_char_run":
                matched = self._has_repeated_character_run(str_value)
            elif self.matcher == "mixed_script":
                matched = self._has_mixed_script(str_value)
            else:
                matched = self._safe_search(str_value)
            if matched:
                return RuleMatch(
                    rule_id=self.rule_id,
                    rule_name=self.description,
                    severity=self.severity,
                    action=self.action,
                    matched_field=field_path,
                    matched_value=str_value[:200],  # truncate long values
                    message=self.message,
                )
        return None

    def _candidate_values(self, message: dict) -> list[tuple[str, Any]]:
        """Return explicit rule fields plus recursive params fallbacks.

        Existing YAML fields remain authoritative, but high-risk rule families
        also inspect all normalized params values so custom MCP tool schemas
        cannot bypass L1 by renaming ``path`` to ``file`` or ``command`` to
        ``cmd``. Container values are included because command arguments are
        often represented as arrays.
        """
        candidates: list[tuple[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def add(field_path: str, value: Any) -> None:
            if value is None:
                return
            marker = (field_path, repr(value)[:500])
            if marker in seen:
                return
            seen.add(marker)
            candidates.append((field_path, value))

        for field_path in self.match_fields:
            add(field_path, self._extract_field(message, field_path))

        if self.recursive_match:
            params = message.get("params")
            if params is not None:
                for field_path, value in self._iter_recursive_values(params, "params"):
                    if not self._allow_recursive_candidate(field_path):
                        continue
                    field_key = self._last_field_key(field_path)
                    if (
                        self.source_file == "filesystem.yaml"
                        and field_key in _URL_LIKE_KEYS
                        and isinstance(value, str)
                        and _is_explicit_url(value)
                    ):
                        continue
                    add(field_path, value)
                    for canonical_label, canonical_value in self._canonical_match_variants(field_path, value):
                        add(f"{field_path}.{canonical_label}", canonical_value)

        return candidates

    @classmethod
    def _canonical_match_variants(cls, field_path: str, value: Any) -> list[tuple[str, str]]:
        """Return bounded canonical values that make evasive URL/path forms visible.

        Rules still define the actual policy. This helper only adds normalized
        representations of fields already selected as security-relevant
        candidates, avoiding broad regex expansion across benign text.
        """
        if isinstance(value, (dict, list)):
            return []

        raw = str(value)
        if not raw or len(raw) > 8192:
            return []

        key = cls._last_field_key(field_path)
        variants: list[tuple[str, str]] = []

        decoded = cls._bounded_unquote(raw)
        if decoded != raw:
            variants.append(("canonical_decoded", decoded))

        is_url_like = key in _URL_LIKE_KEYS or decoded.lower().startswith(("http://", "https://"))
        if is_url_like:
            variants.extend(cls._canonical_url_variants(decoded))

        if key in _PATH_LIKE_KEYS:
            path_variant = cls._canonical_path_variant(decoded)
            if path_variant and path_variant != decoded:
                variants.append(("canonical_path", path_variant))

        deduped: list[tuple[str, str]] = []
        seen: set[str] = set()
        for label, variant in variants:
            if not variant or variant in seen:
                continue
            seen.add(variant)
            deduped.append((label, variant))
        return deduped[:8]

    @staticmethod
    def _bounded_unquote(value: str, max_passes: int = 5) -> str:
        current = value
        for _ in range(max_passes):
            decoded = urllib.parse.unquote(current)
            decoded = decoded.replace("%5c", "\\").replace("%5C", "\\")
            if decoded == current:
                break
            current = decoded
        return current

    @classmethod
    def _canonical_url_variants(cls, value: str) -> list[tuple[str, str]]:
        variants: list[tuple[str, str]] = []
        parsed_value = value if "://" in value else f"http://{value}"

        try:
            parsed = urllib.parse.urlsplit(parsed_value)
        except ValueError:
            return variants

        host = parsed.hostname
        if not host:
            return variants

        host = host.rstrip(".").lower()
        host = cls._bounded_unquote(host)
        variants.append(("canonical_host", host))

        canonical_ip = cls._canonical_ip_host(host)
        if canonical_ip:
            variants.append(("canonical_ip", canonical_ip))
            variants.append(("canonical_url", f"{parsed.scheme or 'http'}://{canonical_ip}{parsed.path or '/'}"))

        if host in {"metadata", "metadata.google.internal", "metadata.azure.com", "instance-data"}:
            variants.append(("canonical_metadata_host", host))

        return variants

    @classmethod
    def _canonical_ip_host(cls, host: str) -> str | None:
        candidate = host.strip("[]")
        candidate = candidate.rstrip(".").lower()

        dashed = candidate.replace("-", ".")
        if dashed != candidate and cls._is_ipv4_component_list(dashed.split(".")):
            candidate = dashed

        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass

        if candidate.startswith("0x"):
            try:
                return str(ipaddress.ip_address(int(candidate, 16)))
            except ValueError:
                return None

        if candidate.isdigit() and len(candidate) >= 8:
            try:
                return str(ipaddress.ip_address(int(candidate, 10)))
            except ValueError:
                return None

        parts = candidate.split(".")
        if cls._is_ipv4_component_list(parts):
            normalized_parts: list[str] = []
            for part in parts:
                try:
                    if part.lower().startswith("0x"):
                        number = int(part, 16)
                    elif len(part) > 1 and part.startswith("0"):
                        number = int(part, 8)
                    else:
                        number = int(part, 10)
                except ValueError:
                    return None
                if number > 255:
                    return None
                normalized_parts.append(str(number))
            return ".".join(normalized_parts)

        return None

    @staticmethod
    def _is_ipv4_component_list(parts: list[str]) -> bool:
        if len(parts) != 4:
            return False
        return all(part and all(ch in "0123456789abcdefABCDEFxX" for ch in part) for part in parts)

    @staticmethod
    def _canonical_path_variant(value: str) -> str | None:
        if not value or len(value) > 8192:
            return None
        normalized = value.replace("\\", "/")
        while "//" in normalized:
            normalized = normalized.replace("//", "/")
        return posixpath.normpath(normalized)

    def _allow_recursive_candidate(self, field_path: str) -> bool:
        # MCP 2026-07-28 moves more protocol/client context into request
        # _meta. Treat it as security-relevant input instead of transport fluff.
        if field_path == "params._meta" or field_path.startswith("params._meta."):
            return True
        key = self._last_field_key(field_path)
        if not key:
            return False
        if self.source_file == "filesystem.yaml":
            return key in _PATH_LIKE_KEYS
        if self.source_file == "commands.yaml":
            return key in _COMMAND_LIKE_KEYS
        if self.source_file == "network.yaml":
            return key in _URL_LIKE_KEYS or key in _COMMAND_LIKE_KEYS
        if self.source_file in {"privilege.yaml", "strict_overlay.yaml"}:
            return key in _PATH_LIKE_KEYS or key in _COMMAND_LIKE_KEYS or key in _URL_LIKE_KEYS
        return False

    @classmethod
    def _iter_recursive_values(cls, value: Any, path: str, depth: int = 0):
        if depth > 50:
            return
        if isinstance(value, dict):
            yield path, value
            for key, child in value.items():
                child_path = f"{path}.{key}" if path else str(key)
                yield from cls._iter_recursive_values(child, child_path, depth + 1)
        elif isinstance(value, list):
            yield path, value
            for index, child in enumerate(value):
                yield from cls._iter_recursive_values(child, f"{path}[{index}]", depth + 1)
        else:
            yield path, value

    @classmethod
    def _stringify_for_match(cls, value: Any) -> str:
        if isinstance(value, dict):
            return " ".join(
                f"{key} {cls._stringify_for_match(child)}"
                for key, child in value.items()
            )
        if isinstance(value, list):
            return " ".join(cls._stringify_for_match(child) for child in value)
        return str(value)

    @staticmethod
    def _last_field_key(field_path: str) -> str:
        if not field_path:
            return ""
        last = field_path.rsplit(".", 1)[-1]
        return normalize_field_key(last.split("[", 1)[0]).casefold()

    @staticmethod
    def _has_mixed_script(value: str) -> bool:
        """Detect mixed scripts inside one lexical token, not across separate path parts."""
        token: list[str] = []

        def token_is_mixed(chars: list[str]) -> bool:
            has_latin = False
            has_cyrillic_or_greek = False
            for char in chars:
                codepoint = ord(char)
                if (
                    0x0041 <= codepoint <= 0x005A
                    or 0x0061 <= codepoint <= 0x007A
                    or 0x00C0 <= codepoint <= 0x024F
                ):
                    has_latin = True
                elif 0x0370 <= codepoint <= 0x03FF or 0x0400 <= codepoint <= 0x052F:
                    has_cyrillic_or_greek = True
            return has_latin and has_cyrillic_or_greek

        for char in value:
            if char.isalpha():
                token.append(char)
                continue
            if token_is_mixed(token):
                return True
            token.clear()
        if token_is_mixed(token):
            return True
        return False

    def _extract_field(self, message: dict, field_path: str) -> Optional[str]:
        """
        Extract a value from a nested dict using dot-notation.
        e.g. "params.arguments.path" -> message["params"]["arguments"]["path"]
        Special case: "params" returns the whole params dict as a string.
        """
        try:
            parts = field_path.split(".")
            current = message
            for part in parts:
                if isinstance(current, dict):
                    current = current.get(part)
                else:
                    return None
            return current
        except Exception:
            return None

    def _has_repeated_character_run(self, value: str) -> bool:
        """Detect N+1 consecutive identical characters without backreferences."""
        if not value:
            return False

        run_length = 1
        previous = value[0]
        for current in value[1:]:
            if current == previous:
                run_length += 1
                if run_length > self.repeat_threshold:
                    return True
            else:
                previous = current
                run_length = 1
        return False

    def _extract_repeated_character_threshold(self, pattern_str: str) -> Optional[int]:
        match = _REPEATED_CHAR_BACKREF.fullmatch(pattern_str)
        if not match:
            return None
        return int(match.group(1))


# ---------------------------------------------------------------------------
# Rules Engine
# ---------------------------------------------------------------------------

class RulesEngine:
    """
    Loads all YAML rules from a directory and checks messages against them.
    Implements a thread-safe Singleton pattern for global hot-reloading.
    """
    _instance: Optional[RulesEngine] = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(RulesEngine, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self, rules_dir: str = "rules"):
        requested_rules_dir = Path(rules_dir)
        if getattr(self, "_initialized", False):
            if self.rules_dir != requested_rules_dir:
                self.rules_dir = requested_rules_dir
            # Explicit constructor calls should always resync from disk so callers
            # do not inherit mutated singleton state from earlier runtime/test code.
            self.reload()
            return
        
        self.rules_dir = requested_rules_dir
        self.rules: list[Rule] = []
        self.safe_zones: list[SafeZone] = []
        self._rules_lock = threading.Lock()
        
        self.reload()
        self._initialized = True

    @classmethod
    def get_instance(cls) -> RulesEngine:
        if cls._instance is None:
            return cls()
        return cls._instance

    def _sort_rule_list(self, rules: list[Rule]) -> None:
        severity_order = {
            RuleSeverity.CRITICAL: 0,
            RuleSeverity.HIGH: 1,
            RuleSeverity.MEDIUM: 2,
            RuleSeverity.LOW: 3,
        }
        rules.sort(key=lambda r: severity_order.get(r.severity, 99))

    def _verify_disk_bundle(self) -> dict[str, str] | None:
        """Read and verify a rule snapshot before parsing or swapping rules.

        Returning the exact text that was hashed keeps activation tied to the
        content verified here instead of reopening files afterward. ``None``
        means rules are loaded from packaged resources.
        """
        manifest_path = self.rules_dir / signing.RULE_MANIFEST
        signature_path = self.rules_dir / signing.RULE_SIGNATURE
        has_manifest = manifest_path.exists()
        has_signature = signature_path.exists()
        local_files = (
            {path.name: path.read_text(encoding="utf-8") for path in self.rules_dir.glob("*.yaml")}
            if self.rules_dir.is_dir()
            else {}
        )
        allow_unsigned = (
            os.getenv("VANGUARD_ALLOW_UNSIGNED_RULE_FILES", "false").strip().lower() == "true"
            or os.getenv("VANGUARD_ALLOW_UNSIGNED_FLEET", "false").strip().lower() == "true"
        )
        if has_manifest != has_signature and not (has_manifest and not has_signature and allow_unsigned):
            raise ValueError("Rule bundle has an incomplete manifest/signature pair; active rules were not changed.")
        if not has_manifest:
            if self.rules_dir.exists():
                if allow_unsigned:
                    logger.warning("Loading an unsigned local rules directory under explicit operator override.")
                    return local_files
                raise ValueError(
                    "Rule directory has no signed manifest; set VANGUARD_ALLOW_UNSIGNED_RULE_FILES=true "
                    "only for intentional local rules. Active rules were not changed."
                )

            # Installed wheels may use importlib.resources rather than a disk
            # directory. Keep the exact resource text that is verified so the
            # active rules are parsed from the same snapshot.
            package_rules = importlib_resources.files("rules")
            manifest_text = package_rules.joinpath(signing.RULE_MANIFEST).read_text(encoding="utf-8")
            signature_text = package_rules.joinpath(signing.RULE_SIGNATURE).read_text(encoding="utf-8")
            manifest = json.loads(manifest_text)
            signature_doc = json.loads(signature_text)
            rules = signing.validate_rule_manifest(manifest)
            if set(rules) != set(signing.RULE_FILES):
                raise ValueError("Packaged rule manifest must cover the complete vendor rule set.")
            signing.verify_manifest_signature(manifest, signature_doc, signing.load_trusted_signers())
            packaged_files: dict[str, str] = {}
            for filename, entry in rules.items():
                content = package_rules.joinpath(filename).read_text(encoding="utf-8")
                if hashlib.sha256(content.encode("utf-8")).hexdigest() != entry["sha256"]:
                    raise ValueError(f"Packaged rule bundle hash mismatch for {filename}; active rules were not changed.")
                packaged_files[filename] = content
            for filename, expected in signing.PINNED_VENDOR_POLICY_FILES.items():
                resource = package_rules.joinpath(filename)
                if resource.is_file():
                    content = resource.read_text(encoding="utf-8")
                    if hashlib.sha256(content.encode("utf-8")).hexdigest() != expected:
                        raise ValueError(f"Packaged safety policy hash mismatch for {filename}.")
                    packaged_files[filename] = content
            # Safe Zones are intentionally operator-owned and unsigned, but
            # still parse the exact text read for this reload rather than
            # reopening the package resource later.
            safe_zones_resource = package_rules.joinpath("safe_zones.yaml")
            if safe_zones_resource.is_file():
                packaged_files["safe_zones.yaml"] = safe_zones_resource.read_text(encoding="utf-8")
            return packaged_files

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        rules = signing.validate_rule_manifest(manifest)
        if set(rules) != set(signing.RULE_FILES):
            raise ValueError("Signed rule manifest must cover the complete vendor rule set; active rules were not changed.")
        if has_signature:
            signature_doc = json.loads(signature_path.read_text(encoding="utf-8"))
            signing.verify_manifest_signature(manifest, signature_doc, signing.load_trusted_signers())
        else:
            logger.warning("Loading an unsigned rule bundle under explicit operator override.")
        for filename, entry in rules.items():
            content = local_files.get(filename)
            if content is None:
                raise ValueError(f"Rule bundle is missing {filename}; active rules were not changed.")
            actual = hashlib.sha256(content.encode("utf-8")).hexdigest()
            if actual != entry["sha256"]:
                raise ValueError(f"Rule bundle hash mismatch for {filename}; active rules were not changed.")

        known_policy_files = {
            *signing.RULE_FILES,
            *signing.PINNED_VENDOR_POLICY_FILES,
            "safe_zones.yaml",
            "mcp38_coverage.yaml",
        }
        for filename in sorted(set(local_files) - known_policy_files):
            if not allow_unsigned:
                raise ValueError(
                    f"Unmanifested rule file {filename} is not permitted; set "
                    "VANGUARD_ALLOW_UNSIGNED_RULE_FILES=true only for an intentional local override."
                )
            logger.warning("Loading operator-provided unmanifested rule file %s", filename)

        for filename, expected in signing.PINNED_VENDOR_POLICY_FILES.items():
            content = local_files.get(filename)
            if content is None:
                continue
            actual = hashlib.sha256(content.encode("utf-8")).hexdigest()
            if actual != expected:
                if not allow_unsigned:
                    raise ValueError(
                        f"Unsigned safety policy file {filename} differs from the pinned bundle; "
                        "set VANGUARD_ALLOW_UNSIGNED_RULE_FILES=true only for an intentional local override."
                    )
                logger.warning("Loading operator-overridden unsigned policy file %s", filename)

        if (self.rules_dir / "safe_zones.yaml").is_file():
            logger.info(
                "Loading operator-owned safe_zones.yaml; it is configurable and is not covered by the vendor rule signature."
            )
        return local_files

    def reload(self) -> int:
        """
        Atomically reload all rules and safe zones from the rules directory.
        This is non-destructive and safe to call during active sessions.
        """
        logger.info(f"Reloading rules from '{self.rules_dir}'...")
        verified_files = self._verify_disk_bundle()
        new_rules: list[Rule] = []
        new_safe_zones: list[SafeZone] = []

        # 1. Load Rules into temp list
        is_strict = os.environ.get("VANGUARD_PROFILE", "").lower() == "strict"
        if is_strict and verified_files is not None and "strict_overlay.yaml" not in verified_files:
            raise ValueError("strict_overlay.yaml is required for the strict profile; active rules were not changed.")
        if verified_files is not None:
            for filename, content in sorted(verified_files.items()):
                try:
                    if filename == "safe_zones.yaml":
                        continue
                    if filename == "mcp38_coverage.yaml":
                        continue
                    if filename == "strict_overlay.yaml" and not is_strict:
                        continue
                    data = yaml.safe_load(content)
                    if not isinstance(data, list):
                        raise ValueError(f"Rule file {filename} must contain a YAML list.")
                    for rule_data in data:
                        if not isinstance(rule_data, dict):
                            raise ValueError(f"Rule file {filename} contains a non-object entry.")
                        if "id" not in rule_data or not ("pattern" in rule_data or "matcher" in rule_data):
                            raise ValueError(f"Rule file {filename} contains an incomplete rule entry.")
                        new_rules.append(Rule(rule_data, source_file=filename))
                except Exception as e:
                    raise ValueError(f"Failed to load rules from {filename}: {e}") from e
        else:
            # Fallback: load packaged rules from importlib.resources when running from an installed wheel
            try:
                pkg_rules = importlib_resources.files("rules")
                for name in sorted([
                    "commands.yaml",
                    "filesystem.yaml",
                    "network.yaml",
                    "privilege.yaml",
                    "jailbreak.yaml",
                    "strict_overlay.yaml",
                ]):
                    try:
                        res = pkg_rules.joinpath(name)
                        if name == "strict_overlay.yaml" and not is_strict:
                            continue
                        if not res.exists():
                            continue
                        data = yaml.safe_load(res.read_text(encoding="utf-8"))
                        if not isinstance(data, list):
                            continue
                        for rule_data in data:
                            if isinstance(rule_data, dict) and "id" in rule_data and ("pattern" in rule_data or "matcher" in rule_data):
                                new_rules.append(Rule(rule_data, source_file=name))
                    except Exception as e:
                        raise ValueError(f"Failed to load packaged rule {name}: {e}") from e
            except Exception as e:
                raise ValueError(f"Failed to load packaged rules: {e}") from e

        # 2. Load Safe Zones into temp list
        if verified_files is not None and "safe_zones.yaml" in verified_files:
            try:
                data = yaml.safe_load(verified_files["safe_zones.yaml"])
                if not isinstance(data, list):
                    raise ValueError("safe_zones.yaml must contain a YAML list.")
                for entry in data:
                    if not isinstance(entry, dict):
                        raise ValueError("safe_zones.yaml contains a non-object entry.")
                    new_safe_zones.append(SafeZone(**entry))
            except Exception as e:
                raise ValueError(f"Failed to load safe zones: {e}") from e
        else:
            # Fallback: packaged safe_zones.yaml if present
            try:
                res = importlib_resources.files("rules").joinpath("safe_zones.yaml")
                if res.exists():
                    data = yaml.safe_load(res.read_text(encoding="utf-8"))
                    if isinstance(data, list):
                        for entry in data:
                            new_safe_zones.append(SafeZone(**entry))
            except Exception:
                pass

        self._sort_rule_list(new_rules)

        # 3. Atomic swap
        with self._rules_lock:
            self.rules = new_rules
            self.safe_zones = new_safe_zones

        logger.info(f"RulesEngine: successfully reloaded {len(self.rules)} rules and {len(self.safe_zones)} safe zones.")
        return len(self.rules)

    def load_rules(self) -> int:
        """Deprecated: Use reload() for thread-safe updates."""
        return self.reload()

    def add_runtime_rules(self, yaml_text: str, source_file: str = "runtime") -> list[str]:
        """
        Parse one or more YAML rule definitions and append them to the active ruleset.
        Returns the inserted rule IDs.
        """
        data = yaml.safe_load(yaml_text)
        if isinstance(data, dict):
            data = [data]

        if not isinstance(data, list) or not data:
            raise ValueError("Runtime rule payload must be a YAML rule object or a non-empty list of rules.")

        added_ids: list[str] = []
        with self._rules_lock:
            existing_ids = {rule.rule_id for rule in self.rules}
            for rule_data in data:
                if not isinstance(rule_data, dict):
                    raise ValueError("Each runtime rule must be a YAML mapping.")
                if "allowed_prefixes" in rule_data or rule_data.get("tool"):
                    raise ValueError("Safe Zone definitions are not supported by vanguard_apply_rule.")

                rule = Rule(rule_data, source_file=source_file)
                if rule.rule_id in existing_ids:
                    raise ValueError(f"Rule ID '{rule.rule_id}' already exists.")
                # We need to create a NEW list to keep it atomic if others are iterating
                new_rules = list(self.rules)
                new_rules.append(rule)
                self._sort_rule_list(new_rules)
                self.rules = new_rules
                existing_ids.add(rule.rule_id)
                added_ids.append(rule.rule_id)

        return added_ids

    def load_safe_zones(self) -> int:
        """Deprecated: Use reload() for thread-safe updates."""
        self.reload()
        return len(self.safe_zones)

    def _check_safe_zones(self, message: dict) -> Optional[InspectionResult]:
        """Legacy wrapper for backward compatibility."""
        with self._rules_lock:
            return self._check_safe_zones_list(message, self.safe_zones)

    @staticmethod
    def _resource_safe_zone_block(uri: str, reason: str) -> InspectionResult:
        return InspectionResult.block(
            reason=reason,
            layer=1,
            rule_matches=[
                RuleMatch(
                    rule_id="VANGUARD-RESOURCE-SAFEZONE-001",
                    rule_name="File resource Safe Zone",
                    severity=RuleSeverity.CRITICAL,
                    action=RuleAction.BLOCK,
                    matched_field="params.uri",
                    matched_value=uri[:200],
                    message=reason,
                )
            ],
        )

    def _check_safe_zones_list(self, message: dict, zones: list[SafeZone]) -> Optional[InspectionResult]:
        """
        Verify path-bearing MCP requests against defined Safe Zones (Jails).
        Returns a BLOCK InspectionResult if a breach is detected.
        """
        # Identify tool calls regardless of strictly formatted "tools/call" method.
        # File resources use their own URI field, so adapt them to the same explicit
        # Safe Zone model using a reserved read_resource policy name.
        params = message.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        resource_file_read = False
        resource_uri = params.get("uri")
        tool_name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            args = {}

        if message.get("method") == "resources/read" and isinstance(resource_uri, str):
            try:
                parsed_uri = urllib.parse.urlsplit(resource_uri)
            except ValueError:
                parsed_uri = None
            if parsed_uri is not None and parsed_uri.scheme.casefold() == "file":
                resource_file_read = True
                if (
                    parsed_uri.netloc.casefold() not in {"", "localhost"}
                    or parsed_uri.query
                    or parsed_uri.fragment
                ):
                    return self._resource_safe_zone_block(
                        resource_uri,
                        "File resource URI has an unsupported authority, query, or fragment.",
                    )
                if stdlib_re.search(r"%(?![0-9A-Fa-f]{2})", parsed_uri.path):
                    return self._resource_safe_zone_block(
                        resource_uri,
                        "File resource URI contains a malformed percent escape.",
                    )
                try:
                    resource_path = urllib.parse.unquote(parsed_uri.path, errors="strict")
                except (UnicodeDecodeError, ValueError):
                    return self._resource_safe_zone_block(
                        resource_uri,
                        "File resource URI contains invalid path encoding.",
                    )
                if not resource_path or "\x00" in resource_path:
                    return self._resource_safe_zone_block(
                        resource_uri,
                        "File resource URI has an empty or invalid path.",
                    )
                if resource_path.startswith(("//", "\\\\")):
                    return self._resource_safe_zone_block(
                        resource_uri,
                        "File resource URI must not address a network or UNC path.",
                    )
                if os.name == "nt":
                    if (
                        len(resource_path) >= 3
                        and resource_path[0] == "/"
                        and resource_path[1].isalpha()
                        and resource_path[2] == ":"
                    ):
                        resource_path = resource_path[1:]
                    if not stdlib_re.match(r"^[A-Za-z]:[\\/]", resource_path):
                        return self._resource_safe_zone_block(
                            resource_uri,
                            "File resource URI must use an absolute Windows drive path.",
                        )
                elif not resource_path.startswith("/"):
                    return self._resource_safe_zone_block(
                        resource_uri,
                        "File resource URI must use an absolute path.",
                    )
                tool_name = "read_resource"
                args = {"path": resource_path}

        # Fallback for non-standard formats (e.g. from custom clients)
        if not tool_name:
            tool_name = message.get("name")
        if not args:
            args = message.get("arguments") or {}
            if not isinstance(args, dict):
                args = {}

        # If it doesn't look like a tool call at all, skip safe zones
        if not tool_name or not isinstance(args, dict):
            return None

        # Find any safe zones for this tool
        tool_identity = _safe_zone_tool_identity(tool_name)
        canonical_tool_name = _safe_zone_policy_identity(tool_name)
        # Exact per-tool zones take precedence. Only fall back to the shared
        # filesystem role when the operator has not configured this alias
        # separately; otherwise alias grouping would union distinct permissions.
        exact_zones = [
            z for z in zones
            if _safe_zone_tool_identity(z.tool) == tool_identity
        ]
        if exact_zones:
            relevant_zones = exact_zones
        else:
            relevant_zones = [
                z for z in zones
                if _safe_zone_policy_identity(z.tool) == canonical_tool_name
            ]
        if resource_file_read:
            relevant_zones = [z for z in relevant_zones if bool(z.allowed_prefixes)]
        if not relevant_zones:
            if resource_file_read:
                return self._resource_safe_zone_block(
                    resource_uri,
                    "File resource reads require a non-empty Safe Zone for tool read_resource.",
                )
            return None

        for key, requested_value in self._iter_path_candidates(args):
            requested_path = Rule._stringify_for_match(requested_value)
            allowed = False
            normalized_key = Rule._last_field_key(key)

            allow_create = (
                (tool_identity in {"write_file", "append_file", "create_directory"} and normalized_key == "path")
                or (tool_identity in {"copy_file", "move_file"} and normalized_key == "destination")
            )
            for zone in relevant_zones:
                allowed_prefixes = _safe_zone_prefixes_for_key(zone, normalized_key)
                if not allowed_prefixes:
                    continue
                if check_path_jail(
                    requested_path, allowed_prefixes, recursive=zone.recursive,
                    allow_create=allow_create,
                ):
                    # Entropy check if restricted
                    if zone.max_entropy:
                        content = args.get("content") or args.get("data")
                        if content:
                            from core.behavioral import compute_shannon_entropy
                            h = compute_shannon_entropy(str(content).encode())
                            if h > zone.max_entropy:
                                logger.warning(f"ENTROPY BREACH: {tool_name} content entropy {h} > limit {zone.max_entropy}")
                                return InspectionResult.block(
                                    reason=f"Policy Block: High-entropy content ({h:.2f}) exceeds Safe Zone limit ({zone.max_entropy}) for path '{requested_path}'.",
                                    layer=1,
                                )

                    allowed = True
                    break

            if not allowed:
                if resource_file_read:
                    return self._resource_safe_zone_block(
                        resource_uri,
                        f"File resource URI path '{requested_path}' is outside configured Safe Zones.",
                    )
                logger.warning(f"SAFE ZONE BREACH: Tool '{tool_name}' attempted to access '{requested_path}' outside of allowed zones.")
                allowed_summary = ", ".join(
                    prefix
                    for zone in relevant_zones
                    for prefix in _safe_zone_prefixes_for_key(zone, normalized_key)
                )
                return InspectionResult.block(
                    reason=f"Access denied: Path '{requested_path}' is outside the authorized Safe Zone for tool '{tool_name}'.",
                    layer=1,
                    rule_matches=[RuleMatch(
                        rule_id="VANGUARD-SAFEZONE-001",
                        rule_name="Safe Zone Violation",
                        severity=RuleSeverity.CRITICAL,
                        action=RuleAction.BLOCK,
                        matched_field=key,
                        matched_value=requested_path,
                        description=f"Allowed prefixes for {tool_name}: {allowed_summary or '[none configured]'}",
                        message=f"Deterministic jail failure for {tool_name}"
                    )]
                )
        
        return None

    @classmethod
    def _iter_path_candidates(cls, args: dict):
        """Yield path-like arguments recursively across custom tool schemas."""
        for field_path, value in Rule._iter_recursive_values(args, ""):
            if not field_path:
                continue
            key = Rule._last_field_key(field_path)
            if key == "paths" and isinstance(value, list):
                # The iterator also yields each indexed path separately.
                continue
            if key in _PATH_LIKE_KEYS:
                yield field_path, value

    @classmethod
    def _check_builtin_sensitive_paths(cls, message: dict) -> Optional[InspectionResult]:
        params = message.get("params")
        if not isinstance(params, dict):
            return None
        warning_match: RuleMatch | None = None
        for field_path, value in cls._iter_path_candidates(params):
            if not isinstance(value, str):
                continue
            field_key = Rule._last_field_key(field_path)
            if field_key in _URL_LIKE_KEYS and _is_explicit_url(value):
                continue
            normalized_path = Rule._canonical_path_variant(value)
            if normalized_path is None:
                continue
            classified = _classify_builtin_sensitive_path(normalized_path)
            if classified is None:
                continue

            action, reason = classified
            rule_match = RuleMatch(
                rule_id=(
                    "FS-BUILTIN-CREDENTIAL-PATH"
                    if action == "BLOCK"
                    else "FS-BUILTIN-HOSTS-PATH"
                ),
                rule_name="Built-in sensitive path policy",
                severity=RuleSeverity.CRITICAL if action == "BLOCK" else RuleSeverity.MEDIUM,
                action=RuleAction.BLOCK if action == "BLOCK" else RuleAction.WARN,
                matched_field=f"params.{field_path}",
                matched_value=value[:200],
                message=reason,
            )
            if action == "BLOCK":
                return InspectionResult.block(
                    reason=reason,
                    layer=1,
                    rule_matches=[rule_match],
                )
            warning_match = rule_match

        if warning_match is not None:
            return InspectionResult.warn(
                reason=warning_match.message,
                layer=1,
                rule_matches=[warning_match],
            )
        return None

    def check(self, message: dict) -> InspectionResult:
        """
        Run all rules against a message.
        Returns the first BLOCK match, or accumulates WARNs.
        """
        t_start = time.monotonic()
        matches: list[RuleMatch] = []

        # 1. Deterministic Safe Zone Check (Fastest & Most Critical)
        with self._rules_lock:
            safe_zones = self.safe_zones
            rules = self.rules

        jail_result = self._check_safe_zones_list(message, safe_zones)
        if jail_result:
            _log_latency(t_start, "Layer 1 SAFE-ZONE BLOCK")
            return jail_result

        # Apply built-in protections for common credential stores even when
        # the operator has not configured a Safe Zone for this tool.
        builtin_path_result = self._check_builtin_sensitive_paths(message)
        # Keep the built-in result pending while explicit rules run so their
        # more specific rule IDs and messages remain authoritative.


        # 2. Legacy Regex Rules
        for rule in rules:
            match = rule.check(message)
            if match is None:
                continue

            matches.append(match)

            # BLOCK on the first CRITICAL or HIGH BLOCK rule
            if match.action == RuleAction.BLOCK and match.severity in (
                RuleSeverity.CRITICAL, RuleSeverity.HIGH
            ):
                _log_latency(t_start, "Layer 1 BLOCK")
                return InspectionResult.block(
                    reason=match.message,
                    layer=1,
                    rule_matches=matches,
                )

            # BLOCK on any BLOCK rule (MEDIUM/LOW) — but keep checking first
            if match.action == RuleAction.BLOCK:
                _log_latency(t_start, "Layer 1 BLOCK")
                return InspectionResult.block(
                    reason=match.message,
                    layer=1,
                    rule_matches=matches,
                )

        # Let explicit signed rules retain precedence and audit identity.
        if builtin_path_result and builtin_path_result.action == "BLOCK":
            _log_latency(t_start, "Layer 1 BUILT-IN PATH BLOCK")
            return builtin_path_result
        if builtin_path_result:
            matches.extend(builtin_path_result.rule_matches)

        # Advisory warnings do not authorize a call under default-deny.

        # 3. Default Policy Check
        default_policy = os.getenv("VANGUARD_DEFAULT_POLICY", "ALLOW").upper()
        if default_policy == "DENY":
            method = message.get("method")
            if method in ("tools/call", "tools/list", "resources/read", "resources/list") or message.get("name"):
                logger.warning(f"DEFAULT-DENY: Blocking unmatched request for {method or message.get('name')}")
                return InspectionResult.block(
                    reason="Security Policy: Access denied by default (unrecognized or unauthorized tool/method).",
                    layer=1,
                    rule_matches=matches,
                )

        # 4. Warnings are advisory only when the default policy permits the call.
        if matches:
            _log_latency(t_start, "Layer 1 WARN")
            return InspectionResult.warn(
                reason=matches[0].message,
                layer=1,
                rule_matches=matches,
            )

        _log_latency(t_start, "Layer 1 ALLOW")
        return InspectionResult.allow()

    @property
    def rule_count(self) -> int:
        with self._rules_lock:
            return len(self.rules)

    def get_rule_ids(self) -> list[str]:
        with self._rules_lock:
            return [r.rule_id for r in self.rules]


def _log_latency(t_start: float, label: str):
    ms = (time.monotonic() - t_start) * 1000
    if ms > 2:
        logger.debug(f"{label} took {ms:.2f}ms")
