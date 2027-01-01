"""
guards_md.py: Zero-dependency Python 3.9+ reference implementation of the
GUARDS.md 1.0 open file format, monotonic directory policy inheritance,
deny_paths glob matching, GUARDRAILS.md converter, and bounded-lookahead
streaming PII/secret redaction across all 36 built-in Tier-0 detectors.

Uses Python standard library modules only.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import (
    AbstractSet,
    Any,
    AsyncIterable,
    AsyncIterator,
    Dict,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
    Union,
)

__all__ = [
    "AGENTS_MD_FENCE_END",
    "AGENTS_MD_FENCE_START",
    "AGENTS_MD_LINK_BLOCK",
    "ALL_PII_CATEGORIES",
    "CANONICAL_GUARDS_MD",
    "CLINICAL_PII_CATEGORIES",
    "FINANCIAL_PII_CATEGORIES",
    "FORBIDDEN_KEYS",
    "GuardsPolicyParseError",
    "MEMORY_WRITE_BOUNDARY_RANK",
    "PERSONAL_PII_CATEGORIES",
    "SECRET_PII_CATEGORIES",
    "StreamRedactor",
    "TEXT_BOUNDARY_RANK",
    "TOOL_CALL_BOUNDARY_RANK",
    "VALID_PRESETS",
    "VALID_STYLES",
    "convert_guardrails_md",
    "create_default_guards_policy",
    "guard_async_stream",
    "guard_stream",
    "insert_or_update_early_fence",
    "load_policy_for_dir",
    "main",
    "match_deny_path",
    "merge_guards_policies",
    "parse_guards_policy",
    "parse_guards_policy_safe",
    "redact_one_pass",
    "unescape_git_diff_path",
]

SECRET_PII_CATEGORIES: Tuple[str, ...] = (
    "PEM_PRIVATE_KEY",
    "OPENAI_KEY",
    "ANTHROPIC_KEY",
    "GITHUB_PAT",
    "AWS_KEY",
    "GCP_API_KEY",
    "STRIPE_KEY",
    "SLACK_TOKEN",
    "JWT_BEARER",
    "DATABASE_URI",
    "NPM_TOKEN",
    "SENDGRID_KEY",
    "HUGGINGFACE_TOKEN",
    "DOCKER_PAT",
    "DIGITALOCEAN_TOKEN",
    "TWILIO_KEY",
    "ENV_SECRET_ASSIGNMENT",
    "PASSWORD",
    "API_KEY",
)

FINANCIAL_PII_CATEGORIES: Tuple[str, ...] = (
    "CREDIT_CARD",
    "IBAN",
    "ROUTING_NUMBER",
    "TIN_EIN",
)

CLINICAL_PII_CATEGORIES: Tuple[str, ...] = (
    "NPI",
    "MRN",
)

PERSONAL_PII_CATEGORIES: Tuple[str, ...] = (
    "SSN",
    "EMAIL",
    "PHONE",
    "IP_ADDRESS",
    "MAC_ADDRESS",
    "DATE_OF_BIRTH",
    "PASSPORT",
    "DRIVERS_LICENSE",
    "STREET_ADDRESS",
    "SOCIAL_HANDLE",
    "CRYPTO_ADDRESS",
)

ALL_PII_CATEGORIES = frozenset(
    SECRET_PII_CATEGORIES
    + FINANCIAL_PII_CATEGORIES
    + CLINICAL_PII_CATEGORIES
    + PERSONAL_PII_CATEGORIES
    + ("CUSTOM_DENYLIST",)
)

VALID_PRESETS = frozenset(("pii", "financial", "clinical", "secrets"))
VALID_STYLES = frozenset(("placeholder", "indexed-placeholder", "mask", "hash", "category-tag"))
FORBIDDEN_KEYS = frozenset(("__proto__", "prototype", "constructor"))
_VALID_TOP_KEYS = frozenset(
    (
        "$schema",
        "guards_spec",
        "actions",
        "issuer",
        "standard",
        "license",
        "mode",
        "preset",
        "allow_subdir_relax",
        "deny_paths",
        "redaction",
        "anti_gaslighting",
        "boundaries",
        "pii_redaction",
        "premise_guard",
    )
)
_VALID_BOUNDARY_KEYS = frozenset(("input", "tool_call", "tool_output", "stream_output", "memory_write"))
_VALID_PII_KEYS = frozenset(
    (
        "enabled",
        "presets",
        "categories",
        "style",
        "code_diff_immunity",
        "holdback_chars",
        "max_token_chars",
        "max_block_chars",
        "vault_enabled",
        "vault_allow_tools",
        "deny_paths",
        "allowlist",
        "denylist",
    )
)
_VALID_PREMISE_KEYS = frozenset(("enabled", "cue_gate", "min_confidence", "revisions", "fail_open"))

TEXT_BOUNDARY_RANK: Dict[str, int] = {
    "off": 0,
    "flag": 1,
    "redact": 2,
    "block": 3,
}

TOOL_CALL_BOUNDARY_RANK: Dict[str, int] = {
    "off": 0,
    "flag": 1,
    "block_secrets": 2,
    "redact": 3,
    "block": 4,
}

MEMORY_WRITE_BOUNDARY_RANK: Dict[str, int] = {
    "off": 0,
    "flag": 1,
    "redact": 2,
    "verify_and_redact": 2,
    "block": 4,
}


class GuardsPolicyParseError(ValueError):
    """Raised when GUARDS.md frontmatter is malformed, duplicated, or unsupported."""

    def __init__(self, message: str, line: Optional[int] = None, folder: str = "") -> None:
        self.line = line
        self.reason = message
        prefix = f"GUARDS.md line {line}: " if line is not None else "GUARDS.md: "
        super().__init__(f"{folder + '/' if folder else ''}{prefix}{message}")


def create_default_guards_policy() -> Dict[str, Any]:
    """Return the default strict GUARDS.md 1.0 policy (enforce mode, deny-all vault)."""
    return {
        "guardsSpec": "1.0",
        "actions": {},
        "issuer": "Framers Lab, Inc.",
        "standard": "GUARDS.md 1.0",
        "license": "Apache-2.0",
        "mode": "enforce",
        "preset": "coding-agent",
        "allowSubdirRelax": False,
        "boundaries": {
            "input": "redact",
            "toolCall": "block_secrets",
            "toolOutput": "redact",
            "streamOutput": "redact",
            "memoryWrite": "redact",
        },
        "piiRedaction": {
            "enabled": True,
            "presets": ["secrets", "pii", "financial", "clinical"],
            "style": "placeholder",
            "codeDiffImmunity": True,
            "holdbackChars": 256,
            "maxTokenChars": 2048,
            "maxBlockChars": 4096,
            "vaultEnabled": False,
            "vaultAllowTools": {},
            "denyPaths": ["**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"],
            "allowlist": [],
            "denylist": [],
        },
        "premiseGuard": {
            "enabled": True,
            "cueGate": True,
            "minConfidence": 0.7,
            "revisions": "allow",
            "failOpen": True,
        },
    }


_BAD_BLANK = re.compile(r"[\x00-\x1f\x7f-\x9f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")


def _scan_line(raw: str, line: Optional[int] = None) -> Tuple[str, int]:
    """Find both separators outside quotes. Keep the colon index relative to raw."""
    quote = ""
    colon = -1
    start = True
    flow = False
    i = 0
    if line and "\r" in raw:
        raise GuardsPolicyParseError("Use LF or CR LF for line endings", line)
    while i < len(raw):
        ch = raw[i]
        if quote:
            if quote == '"' and ch == "\\":
                i += 1
            elif ch == quote:
                if ch == "'" and raw.startswith("''", i):
                    i += 1
                else:
                    quote = ""
        elif start and ch in ("'", '"'):
            quote = ch
            start = False
        elif ch == "#" and (i == 0 or raw[i - 1] == " "):
            if line and _BAD_BLANK.search(raw, i):
                raise GuardsPolicyParseError("Use only spaces outside quotes", line)
            break
        elif start and ch == "[":
            flow = True
        elif flow and ch == ",":
            start = True
        elif not flow and colon < 0 and ch == ":" and (i + 1 == len(raw) or raw[i + 1] == " "):
            colon = i
            start = True
        elif line and _BAD_BLANK.match(ch):
            raise GuardsPolicyParseError("Use only spaces outside quotes", line)
        elif ch != " ":
            start = start and ch == "-" and raw.startswith("- ", i)
        i += 1
    return raw[:i].rstrip(" "), colon


def _strip_inline_comment(raw: str, line: Optional[int] = None) -> str:
    return _scan_line(raw, line)[0].lstrip(" ")


def _unquote_string(val: str, line_num: int) -> str:
    if val.startswith('"'):
        if not re.fullmatch(r'"(?:[^"\\]|\\.)*"', val):
            raise GuardsPolicyParseError("Unterminated double-quoted string", line_num)
        return val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if val.startswith("'"):
        if not re.fullmatch(r"'(?:[^']|'')*'", val):
            raise GuardsPolicyParseError("Unterminated single-quoted string", line_num)
        return val[1:-1].replace("''", "'")
    return val


_NON_STRING_PATTERN = re.compile(
    r"^(?:true|false|null|~|[?-]|"
    r"[+-]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[+-]?[0-9]+)?|\.inf)|"
    r"""\.nan|(?-i:0x)[0-9a-f]+|(?-i:0o)[0-7]+)$|^[\[{%]|^[^"'].*:(?: |$)""",
    re.IGNORECASE | re.ASCII,
)


def _parse_list_string(raw: str, line_num: int, key: str) -> str:
    if not raw.startswith(("'", '"')) and _BAD_BLANK.search(raw):
        raise GuardsPolicyParseError("Use only spaces outside quotes", line_num)
    value = _unquote_string(raw, line_num)
    if not value.strip(" "):
        raise GuardsPolicyParseError("Remove the empty entry or write [] for an empty list", line_num)
    if (_NON_STRING_PATTERN.match(raw) or raw.startswith(("&", "|", ">", "@", "`", "- ", "? "))
            or (key != "deny_paths" and raw.startswith("*"))):
        raise GuardsPolicyParseError(f"Put quotes around each text entry in {key or 'the list'}", line_num)
    if key == "deny_paths":
        _validate_pattern(value, line_num)
    elif key == "categories" and value not in ALL_PII_CATEGORIES:
        raise GuardsPolicyParseError(f'Unknown category "{value}"', line_num)
    elif key == "presets" and value not in VALID_PRESETS:
        raise GuardsPolicyParseError(f'Unknown preset "{value}"', line_num)
    elif key in ("commands", "tools") and not value.strip(" *"):
        raise GuardsPolicyParseError("Give the pattern more than stars and spaces", line_num)
    elif raw.startswith("!"):
        raise GuardsPolicyParseError("Put quotes around text starting with !", line_num)
    return value


def _validate_pattern(value: str, line: Optional[int] = None) -> None:
    if not value.strip(" "):
        raise GuardsPolicyParseError("Write a non-empty pattern", line)
    if value.startswith("!"):
        raise GuardsPolicyParseError("Remove ! and list only files to close", line)
    if "{" in value or "}" in value:
        raise GuardsPolicyParseError("Write separate entries instead of braces", line)
    if "\\" in value:
        raise GuardsPolicyParseError("Use / between folders", line)
    if value in ("/", "./") or "//" in value:
        raise GuardsPolicyParseError("Write a name between slashes and after a leading slash", line)
    for part in value.removeprefix("./").split("/"):
        if part in (".", ".."):
            raise GuardsPolicyParseError("Remove . and .. except for an initial ./", line)
        if "**" in part and part != "**":
            raise GuardsPolicyParseError("Use * within a name and ** as a whole path part", line)


def _parse_scalar(cleaned: str, line_num: int, key: str = "") -> Any:
    """Parse a value after the line scanner has removed any comment."""
    if cleaned.startswith("[") and cleaned.endswith("]"):
        inner = cleaned[1:-1].strip(" ")
        if not inner:
            return []
        items: List[str] = []
        start = i = 0
        quote = ""
        while i < len(inner):
            ch = inner[i]
            if quote:
                if quote == '"' and ch == "\\":
                    i += 1
                elif ch == quote:
                    if ch == "'" and inner.startswith("''", i):
                        i += 1
                    else:
                        quote = ""
            elif ch == ",":
                items.append(_parse_list_string(inner[start:i].strip(" "), line_num, key))
                start = i + 1
            elif i == start:
                if ch == " ":
                    start += 1
                elif ch in ("'", '"'):
                    quote = ch
            i += 1
        items.append(_parse_list_string(inner[start:].strip(" "), line_num, key))
        return items
    if cleaned in ("-", "?") or cleaned.startswith(("*", "&", "!", "|", ">", "{", "[", "@", "%", "`", "- ", "? ")):
        raise GuardsPolicyParseError("Put quotes around this text", line_num)
    word = cleaned.translate(_ASCII_FOLD)
    if word in ("null", "~"):
        return None
    if word == "true":
        return True
    if word == "false":
        return False
    if re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?", cleaned):
        if "." in cleaned:
            return float(cleaned)
        # Avoid the runtime's decimal conversion limit on oversized integers.
        digits = cleaned.lstrip("-").lstrip("0") or "0"
        if len(digits) > 5:
            raise GuardsPolicyParseError("Number outside the supported range", line_num)
        return int(digits) * (-1 if cleaned.startswith("-") else 1)
    return _unquote_string(cleaned, line_num)


def _expect_bool(val: Any, key: str, line_num: int) -> bool:
    if not isinstance(val, bool):
        raise GuardsPolicyParseError(f"Expected boolean for {key}", line_num)
    return val


class _ParsedPolicy(dict):
    # Remember declarations separately so default values never count as child rules.
    source_lines: Dict[str, int]

    def copy(self) -> "_ParsedPolicy":
        result = _ParsedPolicy(self)
        result.source_lines = self.source_lines.copy()
        return result


def _header_settings(lines: List[str], *, require_version: bool = True) -> Tuple[int, str]:
    """Check the version first and find the limit even if denylist comes first."""
    found = False
    version = ""
    redaction = False
    limit = None
    for number, raw in enumerate(lines[1:], 2):
        if raw == "---":
            break
        if not raw or raw.lstrip(" ").startswith("#"):
            continue
        if not raw.startswith(" "):
            redaction = bool(re.fullmatch(r"""(["']?)(?:pii_)?redaction\1 *: *(?: #.*)?""", raw))
            spec = re.match(r"""(["']?)guards_spec\1 *:(?= |$)""", raw)
            if spec:
                found = True
                value = _strip_inline_comment(raw[spec.end():])
                try:
                    version = _unquote_string(value, number)
                except GuardsPolicyParseError:
                    continue  # Report malformed quotes in file order.
                if (value and value[0] not in "[{*&|>@%`" and version not in ("1.0", "1.1")
                        and not _BAD_BLANK.search(value)):
                    raise GuardsPolicyParseError(
                        f"this file is written for {version}, and this program reads 1.0 and 1.1. Update the program", number
                    )
        elif redaction and limit is None:
            match = re.fullmatch(r"""  (["']?)max_token_chars\1 *: +0*([0-9]{1,5}) *(?: #.*)?""", raw)
            if match and 64 <= int(match[2]) <= 16384:
                limit = int(match[2])
    if require_version and not found:
        raise GuardsPolicyParseError('Add guards_spec: "1.0"', 1)
    return limit or 2048, version


def _check_denylist(term: str, limit: int, number: int) -> None:
    if len(term) > limit:
        raise GuardsPolicyParseError(f"denylist entry exceeds max_token_chars ({limit})", number)


def _set_scalar(policy: Dict[str, Any], section: str, key: str, raw: str, line: int) -> None:
    """Validate each field as encountered so a later syntax error cannot mask it."""
    if key in ("issuer", "standard", "license", "$schema") and not section:
        text = _parse_list_string(raw, line, key)
        if key != "$schema":
            policy[key] = text
        return
    if key == "guards_spec" and not section:
        version = _unquote_string(raw, line)
        if version not in ("1.0", "1.1"):
            raise GuardsPolicyParseError("Use guards_spec 1.0 or 1.1", line)
        policy["guardsSpec"] = version
        return
    value = _parse_scalar(raw, line, key)
    name, *parts = key.split("_")
    field = name + "".join(part.capitalize() for part in parts)
    if not section:
        if key == "allow_subdir_relax":
            value = _expect_bool(value, key, line)
        elif key == "mode" and value not in ("enforce", "dry-run"):
            raise GuardsPolicyParseError("Invalid mode", line)
        elif key == "preset" and value not in ("coding-agent", "support-vault", "clinical-building-block", "custom"):
            raise GuardsPolicyParseError("Invalid preset", line)
        target = policy
    elif section == "boundaries":
        actions = {"tool_call": TOOL_CALL_BOUNDARY_RANK, "memory_write": MEMORY_WRITE_BOUNDARY_RANK}
        if not isinstance(value, str) or value not in actions.get(key, TEXT_BOUNDARY_RANK):
            raise GuardsPolicyParseError(f"Invalid boundaries.{key} action", line)
        if key == "memory_write" and value == "verify_and_redact":
            value = "redact"
        target = policy["boundaries"]
    elif section in ("redaction", "pii_redaction"):
        target = policy["piiRedaction"]
        ranges = {"holdback_chars": (64, 1024), "max_token_chars": (64, 16384), "max_block_chars": (256, 65536)}
        if key in ranges:
            low, high = ranges[key]
            if type(value) is not int or not low <= value <= high:
                raise GuardsPolicyParseError(f"{section}.{key} must be in [{low}, {high}]", line)
        elif key == "style":
            if not isinstance(value, str) or value not in VALID_STYLES:
                raise GuardsPolicyParseError(f"{section}.style is unknown", line)
        else:
            value = _expect_bool(value, f"{section}.{key}", line)
    else:
        target = policy["premiseGuard"]
        if key == "min_confidence":
            if type(value) not in (float, int) or not 0 <= value <= 1:
                raise GuardsPolicyParseError("premise_guard.min_confidence must be in [0, 1]", line)
            value = float(value)
        elif key == "revisions":
            if value not in ("allow", "deny"):
                raise GuardsPolicyParseError("Invalid premise_guard.revisions", line)
        else:
            value = _expect_bool(value, key, line)
    target[field] = value


def _read_list(raw: str, line: int, key: str, path: str) -> List[str]:
    values = _parse_scalar(raw, line, key) if raw else []
    if not isinstance(values, list):
        raise GuardsPolicyParseError(f"Write {path} as a list or []", line)
    return values


_BUILTIN_ACTIONS = frozenset((
    "publish_package", "push_code", "deploy", "delete_data", "delete_files",
    "spend_money", "post_public", "send_email", "send_message",
))


def _action_decision(raw: str, line: int) -> str:
    value = _unquote_string(raw, line)
    if value not in ("ask", "deny"):
        raise GuardsPolicyParseError("Choose ask or deny for the action", line)
    return value


def _finish_action(name: str, rule: Dict[str, Any], line: int) -> None:
    if "decision" not in rule:
        raise GuardsPolicyParseError(f"Give {name} a decision of ask or deny", line)
    for key in ("commands", "tools"):
        rule[key] = list(dict.fromkeys(rule.get(key, [])))
    if name not in _BUILTIN_ACTIONS and not (rule["commands"] or rule["tools"]):
        raise GuardsPolicyParseError(f"Give {name} a pattern in commands or tools", line)


_SECTION_KEYS = {
    "boundaries": _VALID_BOUNDARY_KEYS,
    "redaction": _VALID_PII_KEYS,
    "pii_redaction": _VALID_PII_KEYS,
    "premise_guard": _VALID_PREMISE_KEYS,
    "anti_gaslighting": _VALID_PREMISE_KEYS,
}


def parse_guards_policy(markdown: str) -> Dict[str, Any]:
    """Parse GUARDS.md YAML frontmatter strictly according to GUARDS.md 1.0 and 1.1."""
    lines = markdown.removeprefix("\ufeff").replace("\r\n", "\n").split("\n")
    if lines[0] != "---":
        raise GuardsPolicyParseError("Start the file with --- on its own line", 1)
    limit, version = _header_settings(lines)
    try:
        return _parse_header(lines, limit, version)
    except GuardsPolicyParseError as exc:
        # Preserve the spelling of the section even for errors in nested lists.
        if exc.line and lines[exc.line - 1].startswith(" "):
            for i in range(exc.line - 2, 0, -1):
                if not lines[i] or lines[i].startswith((" ", "#")):
                    continue
                section = re.match(r"""(["']?)((?:pii_)?redaction)\1 *:""", lines[i])
                if section and not exc.reason.startswith(section[2]):
                    raise GuardsPolicyParseError(f"{section[2]}: {exc.reason}", exc.line) from exc
                break
        raise


def _parse_header(lines: List[str], limit: int, version: str) -> Dict[str, Any]:
    policy = _ParsedPolicy(create_default_guards_policy())
    source = policy.source_lines = {}
    action = None
    paths: Dict[str, List[str]] = {}
    # Each open level holds a map (no list) or the list being filled.
    stack: List[Tuple[str, Optional[List[str]]]] = [("", None)]
    pending = None
    closed = False
    for number, raw in enumerate(lines[1:], 2):
        if raw == "---":
            closed = True
            break
        text, colon = _scan_line(raw, number)
        if not text:
            continue
        indent = len(text) - len(text.lstrip(" "))
        depth = indent // 2
        content = text[indent:]
        item = content == "-" or content.startswith("- ")
        if pending and indent <= 2 * (len(stack) - 2) and not item:
            raise GuardsPolicyParseError(f"Give {pending} a value or an indented entry", source[pending])
        pending = None
        if indent % 2 or depth >= len(stack):
            raise GuardsPolicyParseError("Indent each level by two spaces", number)
        if action and depth <= 1:
            _finish_action(action, policy["actions"][action], source[f"actions.{action}"])
            action = None
        del stack[depth + 1:]
        prefix, entries = stack[-1]
        if item:
            if entries is None:
                raise GuardsPolicyParseError("Indent list entries two spaces below their key", number)
            owner = prefix.rsplit(".", 1)[-1] if depth <= 2 or action else ""
            entry = _parse_list_string(content[1:].strip(" "), number, owner)
            if owner == "denylist":
                _check_denylist(entry, limit, number)
            entries.append(entry)
            continue
        if entries is not None:
            raise GuardsPolicyParseError("Use - before each list entry", number)
        if colon < 0:
            raise GuardsPolicyParseError("Write a key followed by a colon and a space", number)
        raw_key = text[:colon].strip(" ")
        if prefix == "actions":
            key = _parse_list_string(raw_key, number, "actions")
        elif depth == 2 and not action:
            key = _parse_list_string(raw_key, number, "vault_allow_tools")
        else:
            key = _unquote_string(raw_key, number)
        if not key or key in FORBIDDEN_KEYS:
            raise GuardsPolicyParseError(f'Forbidden key "{key}"', number)
        if depth < 2 and prefix != "actions":
            allowed = _VALID_TOP_KEYS if not depth else _SECTION_KEYS[prefix]
            if key not in allowed:
                raise GuardsPolicyParseError(f'Unknown {prefix or "top-level"} key "{key}"', number)
        path = f"{prefix}.{key}" if prefix else key
        if path in source:
            raise GuardsPolicyParseError(f'Duplicate key "{key}"', number)
        source[path] = number
        if "redaction" in source and "pii_redaction" in source:
            raise GuardsPolicyParseError("Use only one of redaction and pii_redaction", number)
        if "premise_guard" in source and "anti_gaslighting" in source:
            raise GuardsPolicyParseError("Use only one of premise_guard and anti_gaslighting", number)
        if path == "redaction.deny_paths":
            raise GuardsPolicyParseError("Write deny_paths at the top level", number)
        rest = text[colon + 1:].strip(" ")
        if not rest:
            pending = path
        if path == "actions" and version == "1.0":
            raise GuardsPolicyParseError('actions needs guards_spec: "1.1"', number)
        if prefix == "actions":
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key):
                raise GuardsPolicyParseError("Use up to 64 lowercase letters, digits or _, starting with a letter", number)
            action = key
            policy["actions"][key] = {}
            if rest:
                policy["actions"][key]["decision"] = _action_decision(rest, number)
            else:
                stack.append((path, None))
        elif action:
            rule = policy["actions"][action]
            if key == "decision":
                rule[key] = _action_decision(rest, number)
            elif key in ("commands", "tools"):
                rule[key] = _read_list(rest, number, key, path)
                if not rest:
                    stack.append((path, rule[key]))
            else:
                raise GuardsPolicyParseError("Use decision, commands or tools in an action", number)
        elif (not depth and (key in _SECTION_KEYS or key == "actions")) or (depth == 1 and key == "vault_allow_tools"):
            if not rest:
                stack.append((path, None))
            elif rest != "{}":
                raise GuardsPolicyParseError(f"{path} must be a mapping", number)
        elif depth == 2 or key in ("deny_paths", "presets", "categories", "allowlist", "denylist"):
            owner = "" if depth == 2 else key
            values = _read_list(rest, number, owner, path)
            if depth == 2:
                policy["piiRedaction"]["vaultAllowTools"][key] = values
            elif key == "deny_paths":
                paths[prefix] = values
            else:
                if key == "denylist":
                    for term in values:
                        _check_denylist(term, limit, number)
                policy["piiRedaction"][key] = values
            if not rest:
                stack.append((path, values))
        elif not rest:
            raise GuardsPolicyParseError(f"Give {path} a value", number)
        else:
            _set_scalar(policy, prefix, key, rest, number)
    if pending:
        raise GuardsPolicyParseError(f"Give {pending} a value or an indented entry", source[pending])
    if action:
        _finish_action(action, policy["actions"][action], source[f"actions.{action}"])
    if not closed:
        raise GuardsPolicyParseError("End the rules with --- on its own line", len(lines))
    pii = policy["piiRedaction"]
    for key in ("categories", "presets", "denylist", "allowlist"):
        if key in pii and len(pii[key]) > 1:
            pii[key] = list(dict.fromkeys(pii[key]))
    for tool, args in pii["vaultAllowTools"].items():
        pii["vaultAllowTools"][tool] = list(dict.fromkeys(args))
    if paths:
        combined = paths.get("", []) + paths.get("pii_redaction", [])
        pii["denyPaths"] = _unique_paths(map(_normalize_deny_pattern, combined))
    return policy


def parse_guards_policy_safe(
    markdown: str, fallback: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Fail-closed wrapper returning {'ok': bool, 'policy': dict, 'error'?: str}."""
    try:
        return {"ok": True, "policy": parse_guards_policy(markdown)}
    except Exception as exc:
        return {
            "ok": False,
            "policy": copy.deepcopy(fallback) if fallback is not None else create_default_guards_policy(),
            "error": str(exc),
        }


def _union_preserve(a: Sequence[str], b: Sequence[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in list(a) + list(b):
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _expand_categories(pii_policy: Dict[str, Any]) -> List[str]:
    if "categories" in pii_policy and pii_policy["categories"] is not None:
        cats = _union_preserve(pii_policy["categories"], [])
        if "ENV_SECRET_ASSIGNMENT" in cats and "PASSWORD" not in cats:
            cats.append("PASSWORD")
        return cats
    out: List[str] = []
    for preset in pii_policy.get("presets", []):
        if preset == "secrets":
            out = _union_preserve(out, SECRET_PII_CATEGORIES)
        elif preset == "financial":
            out = _union_preserve(out, FINANCIAL_PII_CATEGORIES)
        elif preset == "clinical":
            out = _union_preserve(out, CLINICAL_PII_CATEGORIES)
        elif preset == "pii":
            out = _union_preserve(out, PERSONAL_PII_CATEGORIES)
    return out


def _subfolder_paths(markdown: str) -> Tuple[List[str], bool]:
    """Skip unrelated sections by indentation, including syntax from newer versions."""
    lines = markdown.removeprefix("\ufeff").replace("\r\n", "\n").split("\n")
    if lines[0] != "---":
        return [], False
    lists: Dict[int, List[str]] = {}
    legacy = extra = False
    active = None
    for number, raw in enumerate(lines[1:], 2):
        if "\r" in raw:
            raise GuardsPolicyParseError("Use LF or CR LF for line endings", number)
        text = raw.lstrip(" ")
        if not text or text.startswith("#"):
            continue
        indent = len(raw) - len(text)
        if active is not None:
            level, start, block = active
            if indent > level or text == "-" or text.startswith("- "):
                item = _strip_inline_comment(text, number)
                if not block or indent != level + 2 or not item.startswith("- "):
                    raise GuardsPolicyParseError("Indent each deny_paths entry two spaces and use -", number)
                lists[level].append(_parse_list_string(item[2:].strip(" "), number, "deny_paths"))
                continue
            if block and not lists[level]:
                raise GuardsPolicyParseError("Give deny_paths a list or []", start)
            active = None
        if raw == "---":
            paths = lists.get(0, []) + lists.get(2, [])
            return [_normalize_deny_pattern(path) for path in paths], extra
        if indent == 0:
            legacy = False
        elif indent != 2 or not legacy:
            continue
        match = re.match(r"""^(["']?)(deny_paths|pii_redaction|guards_spec|\$schema)\1 *:""", text)
        if not match:
            if re.match(r"""[\s\x00-\x1f\x7f-\x9f]*(["']?)deny_paths\1[\s\x00-\x1f\x7f-\x9f]*:""", text):
                raise GuardsPolicyParseError("Use only spaces around deny_paths", number)
            extra = True
            continue
        key = match[2]
        if key == "pii_redaction" and indent == 0:
            legacy = not _strip_inline_comment(text[match.end():])
            extra |= not legacy
        elif key == "deny_paths":
            tail = text[match.end():]
            if tail and not tail.startswith(" "):
                if _scan_line(text)[1] >= 0:  # A different key, e.g. deny_paths:other.
                    extra = True
                    continue
                raise GuardsPolicyParseError("Use a space after deny_paths:", number)
            if indent in lists:
                raise GuardsPolicyParseError("Write deny_paths once at this level using spaces", number)
            value = _strip_inline_comment(tail, number)
            if value and not value.startswith("["):
                raise GuardsPolicyParseError("Give deny_paths a list or []", number)
            lists[indent] = _parse_scalar(value, number, key) if value else []
            active = (indent, number, not value)
        elif indent or key not in ("guards_spec", "$schema"):
            extra = True
    raise GuardsPolicyParseError("End the rules with --- on its own line", len(lines))


def merge_guards_policies(
    parent: Dict[str, Any], child: Union[str, Dict[str, Any]], child_folder: str = "",
    *, notices: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Add only the child's declared patterns, relative to the configured root."""
    parts = child_folder.replace("\\", "/").split("/")
    if ".." in parts:
        raise GuardsPolicyParseError("Use a child folder without ..", folder=child_folder)
    folder = "/".join(part for part in parts if part not in ("", "."))
    if folder.startswith("!") or any(c in folder for c in "*?{}"):
        raise GuardsPolicyParseError("Use a literal folder without * ? { } or a leading !", folder=folder)
    if isinstance(child, str):
        try:
            paths, extra = _subfolder_paths(child)
        except GuardsPolicyParseError as exc:
            raise GuardsPolicyParseError(exc.reason, exc.line, folder) from exc
        if extra and notices is not None:
            notices.append(f"{folder}/GUARDS.md: only its deny_paths are read "
                           "(a GUARDS.md below the top adds closed files and sets nothing else)")
    elif isinstance(child, dict) and isinstance(source := getattr(child, "source_lines", None), dict):
        declared = "deny_paths" in source or "pii_redaction.deny_paths" in source
        paths = child["piiRedaction"]["denyPaths"] if declared else []
    else:
        raise GuardsPolicyParseError("Pass the child GUARDS.md text or a parsed policy")
    result = copy.deepcopy(parent)
    if paths:
        scoped = [f"{folder}/{pattern.lstrip('/')}" for pattern in paths] if folder else paths
        result["piiRedaction"]["denyPaths"] = _unique_paths(parent["piiRedaction"]["denyPaths"] + scoped)
    return result


def _merge_request_policy(parent: Dict[str, Any], child: Union[str, Dict[str, Any]]) -> Dict[str, Any]:
    return merge_guards_policies(parent, child)


def _strip_leading_dot_slash(path: str) -> str:
    norm = path.replace("\\", "/")
    start = 0
    while norm.startswith("./", start):
        start += 2
    return norm[start:]


# A pattern reads as in .gitignore: a name alone counts in every folder, a slash in front or inside ties it to the top, and one at
# the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading the result
# again changes nothing.
def _normalize_deny_pattern(pattern: str) -> str:
    path = pattern.replace("\\", "/")
    if path.startswith("./"):
        path = "/" + _strip_leading_dot_slash(path)
    folder = len(path) > 1 and path.endswith("/")
    if path and "/" not in (path[:-1] if folder else path):
        path = "**/" + path
    if folder:
        path += "**"
    return path.lstrip("/") if folder else path


_ASCII_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _unique_paths(patterns: Iterable[str]) -> List[str]:
    # Normalized bare names already have **/ so a leading slash is redundant here.
    first: Dict[str, str] = {}
    for pattern in patterns:
        first.setdefault(pattern.lstrip("/").translate(_ASCII_FOLD), pattern)
    return list(first.values())


def _matches_name(pattern: str, name: str) -> bool:
    if re.search(r"[\udc80-\udcff]", name):
        # Compare both operands as bytes for this one undecodable name.
        name = name.encode("utf-8", "surrogateescape").decode("latin1")
        pattern = pattern.encode("utf-8", "surrogateescape").decode("latin1")
    # Only the most recent star needs to grow if the next character fails.
    i = j = retry = 0
    star = -1
    while j < len(name):
        if i < len(pattern) and pattern[i] == "*":
            star, retry = i, j
            i += 1
        elif i < len(pattern) and pattern[i] in ("?", name[j]):
            i += 1
            j += 1
        elif star >= 0:
            retry += 1
            i, j = star + 1, retry
        else:
            return False
    return all(ch == "*" for ch in pattern[i:])


def _matches_path(pattern: str, names: Sequence[str], ending: str) -> bool:
    # Each row says which path prefixes match the pattern so far.
    parts = pattern.removeprefix("/").split("/")
    row = [True] + [False] * len(names)
    for index, part in enumerate(parts):
        if part == "**":
            if index == len(parts) - 1:
                # A folder rule needs at least one name below the folder.
                return any(row[:-1])
            for j in range(1, len(row)):
                row[j] = row[j] or row[j - 1]
        else:
            row = [False] + [row[j] and _matches_name(part, name) for j, name in enumerate(names)]
    # A matching ancestor closes the file regardless of its ending.
    return any(row[1:-1]) or (row[-1] and pattern.endswith(ending))


def load_policy_for_dir(directory: Union[str, os.PathLike[str]] = ".", *, root: Optional[Path] = None) -> Dict[str, Any]:
    """Load from the configured root, or the nearest repository when called directly."""
    target = Path(directory).resolve()
    if root is None:
        root = next((d for d in (target, *target.parents) if (d / ".git").exists()), target)
    root = Path(root).resolve()
    return _load_policy_chain(root, target.relative_to(root).parts)


_SHOWN_ENDINGS = (".example", ".sample", ".template", ".defaults", ".dist", ".schema", ".d.ts", ".pub")


def match_deny_path(file_path: Union[str, bytes], patterns: Sequence[str]) -> bool:
    """Return True if a repository-relative or absolute file path matches any deny_paths glob."""
    for pattern in patterns:
        _validate_pattern(pattern)
    if isinstance(file_path, bytes):
        file_path = file_path.decode("utf-8", "surrogateescape")
    norm = posixpath.normpath(_strip_leading_dot_slash(file_path))
    if not file_path or norm in (".", "/", "//"):
        return False
    names = norm.lstrip("/").translate(_ASCII_FOLD).split("/")
    ending = ""
    if patterns is not _PY_SELF_PROTECTED_GLOBS:
        ending = next((suffix for suffix in _SHOWN_ENDINGS if names[-1].endswith(suffix)), "")
    for pattern in patterns:
        pat = _normalize_deny_pattern(pattern).translate(_ASCII_FOLD)
        if _matches_path(pat, names, ending):
            return True
    return False


# ---------------------------------------------------------------------------
# Tier-0 Bounded-Lookahead Streaming Redactor (Python stdlib parity)
# ---------------------------------------------------------------------------

_DOC_STRIPE = "_".join(("sk", "test", "4eC39HqLyjWDarjtT1zdp7dc"))
_DOC_AWS = "".join(("AKIA", "IOSFODNN7EXAMPLE"))

def _detector(pattern: str, flags: int = 0) -> re.Pattern[str]:
    # A key can touch a letter in another script.
    return re.compile(pattern, flags | re.ASCII)


_IMMUNE_RES = (
    _detector(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I),
    _detector(r"\bsha(?:256|384|512)-[A-Za-z0-9+/]{43,88}={0,2}(?![A-Za-z0-9+/=])"),
    _detector(r"\b(?:index [0-9a-f]{7,64}\.\.[0-9a-f]{7,64}(?: \d{6})?|commit [0-9a-f]{40})\b", re.I),
    _detector(r"@@ -\d{1,7}(?:,\d{1,7})? \+\d{1,7}(?:,\d{1,7})? @@"),
    _detector(r"(?<![.\d])(?:v|\^|~|@)?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.-]{1,32})?(?![.\d])"),
    _detector(r"(?<![0-9A-Za-z_=-])(?:[0-9a-f]{40}|[0-9a-f]{64})\b"),
    _detector(
        r"\b(?:127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)"
        r"|0\.0\.0\.0|192\.0\.2\.(?:25[0-5]|2[0-4]\d|1?\d?\d)"
        r"|198\.51\.100\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|203\.0\.113\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b"
    ),
    _detector(rf"\b(?:YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|{re.escape(_DOC_STRIPE)}|{re.escape(_DOC_AWS)})\b"),
)

_SYNTH_RE = _detector(
    r"^(?:YOUR[_-]?API[_-]?KEY|YOUR[_-]?SECRET(?:[_-]?KEY)?|YOUR[_-]?TOKEN|sk-test-example-0000|REPLACE[_-]?ME|process\.env\.[\w.]+)$",
    re.I,
)
_CODE_EXPR_VALUE_RE = _detector(
    r"^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|system\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?://|(?:await|return|typeof|new)[ \t\r\n(]|[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+(?=$|[ \t]*[;,)\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\()",
    re.I,
)
_SCREAMING_ENV_KEY_RE = _detector(r"^[A-Z0-9_]*[A-Z][A-Z0-9_]*$")
_SCREAMING_ENV_CODE_REF_RE = _detector(
    r"^(?:process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv\(|std::env::|system\.getenv\()",
    re.I,
)
_RUST_PATH_RE = _detector(r"^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+")
_CAMEL_IDENT_RE = _detector(r"[a-z]+(?:[A-Z][a-z]+)+")
_WIN_DRIVE_PATH_RE = _detector(r"^[A-Za-z]:[\\/]")
_PASSWORD_MASK_RE = _detector(r"(?:\*+|[xX]+|\.+|\u2022+|_+|-+)")
_PERCENT_PLACEHOLDER_RE = _detector(r"%[A-Za-z0-9_]+%")
_CAMEL_PASSWORD_KEY_RE = _detector(r"[a-z][A-Za-z0-9]{0,31}(?:Password|Passwd|Passphrase)")
_SEP_PWD_KEY_RE = _detector(
    r"(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)[_.-]pwd"
)
_CAMEL_PWD_KEY_RE = _detector(
    r"(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)Pwd"
)
_MYSQL_CLI_CONTEXT_RE = _detector(
    r"(?:^|[^A-Za-z0-9_])(?:mysql|mysqldump|mysqladmin|mariadb)(?:$|[^A-Za-z0-9_])",
    re.I,
)
_PASSWORD_STOPWORDS = frozenset(
    (
        "your_password",
        "your-password",
        "yourpassword",
        "your_passwd",
        "your-passwd",
        "your_passphrase",
        "your-passphrase",
        "example_password",
        "dummy_password",
        "sample_password",
        "change_me_placeholder",
        "replace_me",
        "replace-me",
        "current-password",
        "new-password",
        "one-time-code",
        "redacted",
        "password",
        "passphrase",
        "passwd",
        "secret",
        "string",
        "str",
        "int",
        "integer",
        "float",
        "number",
        "bool",
        "boolean",
        "bytes",
        "byte",
        "char",
        "varchar",
        "text",
        "json",
        "jsonb",
        "uuid",
        "object",
        "any",
        "unknown",
        "never",
        "void",
        "nil",
        "none",
        "null",
        "undefined",
        "true",
        "false",
        "optional",
        "required",
        "hidden",
        "masked",
        "encrypted",
        "hashed",
    )
)
_IBAN_COUNTRY_LENGTHS: Dict[str, int] = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BY": 28, "BE": 16, "BA": 20,
    "BR": 29, "BG": 22, "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18, "DO": 28,
    "TL": 23, "SV": 28, "EE": 20, "FO": 18, "FI": 18, "FR": 27, "GE": 22, "DE": 22,
    "GI": 23, "GR": 27, "GL": 18, "GT": 28, "HU": 28, "IS": 26, "IQ": 23, "IE": 22,
    "IL": 23, "IT": 27, "JO": 30, "KZ": 20, "XK": 20, "KW": 30, "LV": 21, "LB": 28,
    "LI": 21, "LT": 20, "LU": 20, "MK": 19, "MT": 31, "MR": 27, "MU": 30, "MC": 27,
    "MD": 24, "ME": 22, "NL": 18, "NO": 15, "PK": 24, "PS": 29, "PL": 28, "PT": 25,
    "QA": 29, "RO": 24, "LC": 32, "SM": 27, "ST": 25, "SA": 24, "RS": 22, "SC": 31,
    "SK": 24, "SI": 19, "ES": 24, "SD": 18, "SE": 24, "CH": 21, "TN": 24, "TR": 26,
    "UA": 29, "AE": 23, "GB": 22, "VA": 22, "VG": 24,
}
_PEM_BEGIN_RE = _detector(r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----")
_PEM_END_RE = _detector(r"-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----")
_PENDING_JWT_RE = _detector(r"(?<![A-Za-z0-9_-])eyJ([A-Za-z0-9_-]{0,8192})(?:\.(?:e|ey|eyJ([A-Za-z0-9_-]{0,16384})(\.[A-Za-z0-9_-]{0,15})?)?)?\Z")
_AFTER_BEARER_RE = _detector(r"\b(?:Bearer|Basic)[ \t]{1,8}\Z")
_AFTER_SECRET_NAME_RE = _detector(
    r"(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)"
    r"[\"']?[ \t]{0,16}[:=][ \t]{0,16}[\"']?\Z"
)
_CLI_PASSWORD = (
    r"(?:^|(?<=[ \t\r\n'\"(`]))(?:--(?!(?:no|without|skip|disable|enable|prompt|ask)[-_.])"
    r"(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})"
    r"|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=)"
)
_PENDING_URI_RE = _detector(
    r"(?:^|[\s\"'`(=,])((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^\s'\"]{0,300})$",
    re.I,
)


_VALID_EIN_PREFIXES = frozenset(
    (
        "01", "02", "03", "04", "05", "06", "10", "11", "12", "13", "14", "15", "16",
        "20", "21", "22", "23", "24", "25", "26", "27", "30", "32", "33", "34", "35",
        "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
        "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62",
        "63", "64", "65", "66", "67", "68", "71", "72", "73", "74", "75", "76", "77",
        "80", "81", "82", "83", "84", "85", "86", "87", "88", "90", "91", "92", "93",
        "94", "95", "98", "99",
    )
)


def _is_valid_luhn(digits: str) -> bool:
    if not re.fullmatch(r"\d{13,19}", digits):
        return False
    total = 0
    dbl = False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if dbl:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        dbl = not dbl
    return total % 10 == 0


def _is_valid_aba(digits: str) -> bool:
    if not re.fullmatch(r"\d{9}", digits):
        return False
    prefix = int(digits[:2])
    if not ((1 <= prefix <= 12) or (21 <= prefix <= 32) or (61 <= prefix <= 72) or prefix == 80):
        return False
    weights = (3, 7, 1)
    return sum((ord(ch) - 48) * weights[idx % 3] for idx, ch in enumerate(digits)) % 10 == 0


def _is_valid_npi(digits: str) -> bool:
    return bool(re.fullmatch(r"[12]\d{9}", digits)) and _is_valid_luhn(f"80840{digits}")


def _is_valid_iban(raw: str) -> bool:
    clean = re.sub(r"\s+", "", raw).upper()
    if len(clean) < 15 or len(clean) > 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", clean):
        return False
    expected_len = _IBAN_COUNTRY_LENGTHS.get(clean[:2])
    if expected_len is not None and len(clean) != expected_len:
        return False
    rearranged = clean[4:] + clean[:4]
    rem = 0
    for ch in rearranged:
        code = ord(ch)
        rem = (rem * 10 + (code - 48)) % 97 if 48 <= code <= 57 else (rem * 100 + (code - 55)) % 97
    return rem == 1


def _extract_valid_iban_end(text: str, start: int) -> Optional[int]:
    if start + 15 > len(text):
        return None
    cc = text[start : start + 2]
    expected_len = _IBAN_COUNTRY_LENGTHS.get(cc)
    if expected_len is None:
        return None
    if not (text[start + 2 : start + 4].isdigit()):
        return None
    alnum_chars: List[str] = []
    i = start
    prev_space = False
    while i < len(text) and (i - start) < 48:
        ch = text[i]
        if ("A" <= ch <= "Z") or ("0" <= ch <= "9"):
            alnum_chars.append(ch)
            prev_space = False
            if len(alnum_chars) == expected_len:
                end_pos = i + 1
                if end_pos < len(text) and text[end_pos].isascii() and text[end_pos].isalnum():
                    return None
                return end_pos if _is_valid_iban("".join(alnum_chars)) else None
        elif ch == " " and not prev_space and len(alnum_chars) >= 4:
            prev_space = True
        else:
            break
        i += 1
    return None


def _is_valid_ssn(val: str, full_text: str = "", start: int = 0) -> bool:
    if "-" in val or " " in val:
        parts = re.split(r"[-\s]", val)
        if len(parts) != 3:
            return False
        a, g, s = (int(p) for p in parts)
    elif len(val) == 9 and val.isdigit():
        left = full_text[max(0, start - 32) : start]
        if not re.search(r"\b(?:ssn|social[ \t]+security(?:[ \t]+number)?)\b[ \t:=#-]{0,12}$", left, re.I | re.ASCII):
            return False
        a, g, s = int(val[:3]), int(val[3:5]), int(val[5:9])
    else:
        return False
    return a != 0 and a != 666 and a < 900 and g != 0 and s != 0


def _is_valid_env_secret_value(val: str) -> bool:
    if _SYNTH_RE.match(val) or _CODE_EXPR_VALUE_RE.match(val):
        return False
    if val in (_DOC_STRIPE, _DOC_AWS):
        return False
    return True


def _is_ascii_word(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ("0" <= ch <= "9") or ch == "_"


def _is_valid_password_key(raw_key: str) -> Tuple[bool, bool]:
    if not raw_key or raw_key in ("PWD", "OLDPWD") or raw_key[0] in ("-", "."):
        return (False, False)
    lower = raw_key.lower()
    if (
        lower in ("password", "passwd", "passphrase")
        or lower.endswith(
            (
                "_password",
                "-password",
                ".password",
                "_passwd",
                "-passwd",
                ".passwd",
                "_passphrase",
                "-passphrase",
                ".passphrase",
            )
        )
        or _CAMEL_PASSWORD_KEY_RE.fullmatch(raw_key) is not None
    ):
        return (True, False)
    if (
        raw_key in ("pwd", "Pwd")
        or _SEP_PWD_KEY_RE.fullmatch(lower) is not None
        or _CAMEL_PWD_KEY_RE.fullmatch(raw_key) is not None
    ):
        return (True, True)
    return (False, False)


def _is_valid_password_value(
    val: str,
    is_quoted: bool,
    is_pwd: bool,
    is_screaming_env_key: bool = False,
) -> bool:
    if len(val) < 8 or len(val) > 256:
        return False
    if val[0] in ("=", ">", ":"):
        return False
    if val in (_DOC_STRIPE, _DOC_AWS) or _SYNTH_RE.match(val) is not None:
        return False
    lower = val.lower()
    if lower in _PASSWORD_STOPWORDS:
        return False
    if lower.startswith(("op://", "vault:", "arn:aws:", "/run/secrets/", "$(", "${{", "{{", "http://", "https://")):
        return False
    if (
        (val.startswith("<") and val.endswith(">"))
        or (val.startswith("{") and val.endswith("}"))
        or (val.startswith("[") and val.endswith("]"))
        or val.startswith("$")
        or _PERCENT_PLACEHOLDER_RE.fullmatch(val) is not None
    ):
        return False
    if _PASSWORD_MASK_RE.fullmatch(val) is not None:
        return False
    if is_screaming_env_key:
        if _SCREAMING_ENV_CODE_REF_RE.match(val) is not None:
            return False
    else:
        if _CODE_EXPR_VALUE_RE.match(val) is not None or _RUST_PATH_RE.match(val) is not None:
            return False
        if not is_quoted:
            if "(" in val or ")" in val:
                return False
            if _CAMEL_IDENT_RE.fullmatch(val) is not None:
                return False
    if is_pwd:
        if val.startswith(("/", "./", "../", "~/")) or _WIN_DRIVE_PATH_RE.match(val) is not None:
            return False
    return True


def _validate_password_p1(val: str, full_text: str, value_start: int, match: re.Match[str]) -> bool:
    raw_key = match.group(1)
    key_start = match.start(1)
    if key_start > 0:
        prev = full_text[key_start - 1]
        if prev in ('"', "'"):
            if key_start >= 2 and _is_ascii_word(full_text[key_start - 2]):
                return False
        elif _is_ascii_word(prev) or prev in ("-", ".", "?", "&"):
            return False
    ok, is_pwd = _is_valid_password_key(raw_key)
    if not ok:
        return False
    between = full_text[match.end(1) : value_start]
    if any(op in between for op in ("==", "!=", "<=", ">=", "=>", "::")):
        return False
    is_quoted = value_start > 0 and full_text[value_start - 1] in ('"', "'")
    is_screaming = _SCREAMING_ENV_KEY_RE.fullmatch(raw_key) is not None
    return _is_valid_password_value(val, is_quoted, is_pwd, is_screaming)


def _validate_password_p2a(val: str, full_text: str, value_start: int, _match: re.Match[str]) -> bool:
    is_quoted = value_start > 0 and full_text[value_start - 1] in ('"', "'")
    return _is_valid_password_value(val, is_quoted, False)


def _validate_password_p2b(val: str, full_text: str, value_start: int, match: re.Match[str]) -> bool:
    if len(val) < 8 or len(val) > 128:
        return False
    flag_start = match.start()
    left_ctx = full_text[max(0, flag_start - 64) : flag_start]
    if _MYSQL_CLI_CONTEXT_RE.search(left_ctx) is None:
        return False
    is_quoted = value_start > 0 and full_text[value_start - 1] in ('"', "'")
    return _is_valid_password_value(val, is_quoted, False)


def _validate_password_p3(val: str, _full_text: str, _value_start: int, _match: re.Match[str]) -> bool:
    if len(val) < 8 or len(val) > 128:
        return False
    return _is_valid_password_value(val, False, False)


_RULES: Tuple[Tuple[str, bool, str, re.Pattern[str], Optional[int], Any], ...] = (
    (
        "PEM_PRIVATE_KEY",
        True,
        "pre",
        _detector(_PEM_BEGIN_RE.pattern + r".*?(?:" + _PEM_END_RE.pattern + r"|\Z)", re.DOTALL),
        None,
        None,
    ),
    (
        "ANTHROPIC_KEY",
        True,
        "pre",
        _detector(r"\bsk-ant-(?:api\d{2}|admin\d{2}|oat\d{2}|sid\d{2})-[A-Za-z0-9_-]{24,160}\b"),
        None,
        None,
    ),
    (
        "OPENAI_KEY",
        True,
        "pre",
        _detector(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}\b|\bsk-[A-Za-z0-9]{40,64}\b"),
        None,
        lambda m, _f, _s, _m2: not _SYNTH_RE.match(m),
    ),
    ("GITHUB_PAT", True, "pre", _detector(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120})\b"), None, None),
    ("AWS_KEY", True, "pre", _detector(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), None, lambda m, _f, _s, _m2: m != _DOC_AWS),
    (
        "AWS_KEY",
        True,
        "pre",
        _detector(
            r"[\"']?\b(?:aws_secret_access_key|aws_session_token|SecretAccessKey)\b[\"']?[ \t]{0,16}[:=][ \t]{0,16}[\"']?([A-Za-z0-9+/=_-]{24,512})[\"']?",
            re.I,
        ),
        1,
        lambda m, _f, _s, _m2: _is_valid_env_secret_value(m),
    ),
    ("GCP_API_KEY", True, "pre", _detector(r"\bAIza[0-9A-Za-z_-]{35}\b"), None, None),
    ("STRIPE_KEY", True, "pre", _detector(r"\b(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120}\b"), None, lambda m, _f, _s, _m2: m != _DOC_STRIPE),
    (
        "SLACK_TOKEN",
        True,
        "pre",
        _detector(
            r"\bxox[abprs]-[0-9A-Za-z-]{16,120}\b|https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,40}\b"
        ),
        None,
        None,
    ),
    ("NPM_TOKEN", True, "pre", _detector(r"\bnpm_[A-Za-z0-9]{30,60}\b"), None, None),
    ("SENDGRID_KEY", True, "pre", _detector(r"\bSG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{30,64}\b"), None, None),
    ("HUGGINGFACE_TOKEN", True, "pre", _detector(r"\bhf_[A-Za-z0-9]{24,64}\b"), None, None),
    ("DOCKER_PAT", True, "pre", _detector(r"\bdckr_pat_[A-Za-z0-9_-]{24,64}\b"), None, None),
    ("DIGITALOCEAN_TOKEN", True, "pre", _detector(r"\bdop_v1_[a-f0-9]{64}\b"), None, None),
    (
        "TWILIO_KEY",
        True,
        "pre",
        _detector(r"\bSK[0-9a-f]{32}\b"),
        None,
        lambda _m, f, s, _m2: bool(re.search(r"\btwilio\b", f[max(0, s - 48) : s + 48], re.I | re.ASCII)),
    ),
    (
        "DATABASE_URI",
        True,
        "pre",
        _detector(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?)://[^:\s'\"/@]{1,64}:[^\s'\"/@]{8,128}@[^\s'\"`<>]{3,200}",
            re.I,
        ),
        None,
        None,
    ),
    ("JWT_BEARER", True, "pre", _detector(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,8192}\.eyJ[A-Za-z0-9_-]{6,16384}\.[A-Za-z0-9_-]{16,}"), None, None),
    (
        "API_KEY",
        True,
        "pre",
        _detector(
            r"\b(?:glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120})\b"
        ),
        None,
        None,
    ),
    (
        "API_KEY",
        True,
        "pre",
        _detector(r"\b(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})(?![A-Za-z0-9._~+/=-])"),
        1,
        lambda m, _f, _s, _m2: _is_valid_env_secret_value(m),
    ),
    (
        "ENV_SECRET_ASSIGNMENT",
        True,
        "pre",
        _detector(
            r"[\"']?\b[A-Za-z0-9_]{0,32}(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)\b[\"']?[ \t]{0,16}[:=][ \t]{0,16}[\"']?([^\s'\"`,;]{12,})[\"']?"
        ),
        1,
        lambda m, _f, _s, _m2: _is_valid_env_secret_value(m),
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(
            r'(?<![A-Za-z0-9_.?&-])["\']?((?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}"([^"\r\n]{8,256})"',
            re.I,
        ),
        2,
        _validate_password_p1,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(
            r"(?<![A-Za-z0-9_.?&-])[\"']?((?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?(?:password|passwd|passphrase|pwd))[\"']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}'([^'\r\n]{8,256})'",
            re.I,
        ),
        2,
        _validate_password_p1,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(
            r"(?<![A-Za-z0-9_.?&-])[\"']?((?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?(?:password|passwd|passphrase|pwd))[\"']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}([^ \t\r\n\x0b\x0c'\"`,;]{8,256})",
            re.I,
        ),
        2,
        _validate_password_p1,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(
            _CLI_PASSWORD + r'"([^"\r\n]{8,256})"',
            re.I,
        ),
        1,
        _validate_password_p2a,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(
            _CLI_PASSWORD + r"'([^'\r\n]{8,256})'",
            re.I,
        ),
        1,
        _validate_password_p2a,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(
            _CLI_PASSWORD + r"([^ \t\r\n\x0b\x0c'\"`;|&<>-][^ \t\r\n\x0b\x0c'\"`;|&<>]{7,255})"
            r"(?![^ \t\r\n\x0b\x0c;|&<>'\"`])",
            re.I,
        ),
        1,
        _validate_password_p2a,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(r'(?<=[ \t])-p"([^"\r\n]{8,128})"'),
        1,
        _validate_password_p2b,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(r"(?<=[ \t])-p'([^'\r\n]{8,128})'"),
        1,
        _validate_password_p2b,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(
            r"(?<=[ \t])-p([^ \t\r\n\x0b\x0c'\"`;|&<>-][^ \t\r\n\x0b\x0c'\"`;|&<>]{7,127})"
        ),
        1,
        _validate_password_p2b,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        _detector(
            r"[?&](?:password|passwd|passphrase|pwd)=([^&# \t\r\n\x0b\x0c'\"`<>]{8,256})",
            re.I,
        ),
        1,
        _validate_password_p3,
    ),
    (
        "CREDIT_CARD",
        False,
        "post",
        _detector(r"(?<![\dA-Za-z_-])(?:\d[ -]?){13,18}\d(?![\dA-Za-z_-])"),
        None,
        lambda m, _f, _s, _m2: (lambda d: not re.match(r"^1[6-9]\d{11}$", d) and _is_valid_luhn(d))(re.sub(r"\D", "", m)),
    ),
    (
        "IBAN",
        False,
        "post",
        _detector(r"\b[A-Z]{2}\d{2}[A-Z0-9 ]{11,38}"),
        None,
        None,
    ),
    (
        "ROUTING_NUMBER",
        False,
        "post",
        _detector(r"(?<!\d)(\d{9})(?!\d)"),
        None,
        lambda m, f, s, _m2: bool(re.search(r"\b(?:routing|aba|rtn|wire|ach|bank)\b", f[max(0, s - 36) : s], re.I | re.ASCII)) and _is_valid_aba(m),
    ),
    (
        "TIN_EIN",
        False,
        "post",
        _detector(r"\b(\d{2}-\d{7})\b"),
        None,
        lambda m, f, s, _m2: m[:2] in _VALID_EIN_PREFIXES and bool(re.search(r"\b(?:ein|tin|tax\s*id|employer\s*id|fein)\b", f[max(0, s - 48) : s], re.I | re.ASCII)),
    ),
    (
        "NPI",
        False,
        "post",
        _detector(r"(?<!\d)([12]\d{9})(?!\d)"),
        None,
        lambda m, f, s, _m2: bool(re.search(r"\b(?:npi|provider\s*(?:id|number|#))\b", f[max(0, s - 32) : s], re.I | re.ASCII)) and _is_valid_npi(m),
    ),
    (
        "MRN",
        False,
        "post",
        _detector(r"\b(?:mrn|medical[ \t]+record(?:[ \t]+number|[ \t]+id)?|patient[ \t]+id)[ \t]{0,4}[:#-]?[ \t]{0,8}([A-Z]{0,3}\d{5,12})\b", re.I),
        1,
        None,
    ),
    (
        "SSN",
        False,
        "post",
        _detector(r"(?<![\dA-Za-z-])(?:\d{3}[-\s]\d{2}[-\s]\d{4}|\d{9})(?![\dA-Za-z-])"),
        None,
        lambda m, f, s, _m2: _is_valid_ssn(m, f, s),
    ),
    (
        "EMAIL",
        False,
        "post",
        _detector(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16}\b"),
        None,
        lambda m, f, s, _m2: not re.search(r"@(?:example\.(?:com|org|net)|localhost|test\.local)$", m, re.I | re.ASCII)
        and not (m.lower().startswith("git@") and f[s + len(m) : s + len(m) + 1] == ":")
        and not re.search(r"@[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif)$", m, re.I | re.ASCII),
    ),
    (
        "PHONE",
        False,
        "post",
        _detector(r"(?<!\d)(?:\+?1[-.\s]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[-.\s][2-9]\d{2}[-.\s]\d{4}(?!\d)"),
        None,
        None,
    ),
    (
        "IP_ADDRESS",
        False,
        "post",
        _detector(r"(?<![.\dA-Za-z])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![.\dA-Za-z])"),
        None,
        None,
    ),
    (
        "MAC_ADDRESS",
        False,
        "post",
        _detector(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
        None,
        None,
    ),
    (
        "DATE_OF_BIRTH",
        False,
        "post",
        _detector(r"\b(?:dob|date[ \t]{1,4}of[ \t]{1,4}birth|born(?:[ \t]{1,4}on)?)[ \t]{0,4}[:=-]?[ \t]{0,8}(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})\b", re.I),
        1,
        None,
    ),
    (
        "PASSPORT",
        False,
        "post",
        _detector(r"\bpassport(?:[ \t]{0,4}(?:no\.?|number|#|id))?[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9]{6,12})\b", re.I),
        1,
        lambda m, _f, _s, _m2: bool(re.search(r"\d{4,}", m, re.ASCII)),
    ),
    (
        "DRIVERS_LICENSE",
        False,
        "post",
        _detector(r"\b(?:driver'?s?[ \t]{1,4}license|dl(?:[ \t]{0,4}#|[ \t]{0,4}no\.?)?)[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9-]{6,16})\b", re.I),
        1,
        lambda m, _f, _s, _m2: bool(re.search(r"\d{4,}", m, re.ASCII)),
    ),
    (
        "STREET_ADDRESS",
        False,
        "post",
        _detector(r"\b\d{1,6}[ \t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \t]{1,4}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Terrace|Ter|Circle|Cir|Trail|Trl)\.?(?:[ \t]{0,4},?[ \t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \t]{0,4}[A-Za-z0-9-]{1,10})?\b"),
        None,
        None,
    ),
    (
        "SOCIAL_HANDLE",
        False,
        "post",
        _detector(r"\b(?:https?://(?:www\.)?(?:x\.com|twitter\.com|instagram\.com|tiktok\.com|linkedin\.com/in)/[A-Za-z0-9_.-]{2,40}|u/[A-Za-z0-9_-]{3,24})\b"),
        None,
        None,
    ),
    (
        "CRYPTO_ADDRESS",
        False,
        "post",
        _detector(r"\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})\b"),
        None,
        lambda m, f, s, _m2: bool(re.search(r"\b(?:eth|ethereum|wallet|address|crypto|usdc|usdt)\b", f[max(0, s - 48) : s + 48], re.I | re.ASCII)) if m.startswith("0x") else True,
    ),
)


_PENDING_PWD_P1_RE = _detector(
    r'(?<![A-Za-z0-9_.?&-])["\']?((?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}(?:"([^"\r\n]*)|\'([^\'\r\n]*))$',
    re.I,
)
_PENDING_PWD_P2A_RE = _detector(
    _CLI_PASSWORD + r'(?:"([^"\r\n]*)|\'([^\'\r\n]*))$',
    re.I,
)
_PENDING_PWD_P2B_RE = _detector(
    r'(?<=[ \t])-p(?:"([^"\r\n]*)|\'([^\'\r\n]*))$',
)


def _find_pending_quoted_password(
    win: str,
) -> Optional[Tuple[int, int, str, int, bool, bool]]:
    pos = 0
    while pos < len(win):
        m1 = _PENDING_PWD_P1_RE.search(win, pos)
        if m1 is None:
            break
        raw_key = m1.group(1)
        key_start = m1.start(1)
        left_ok = True
        if key_start > 0:
            prev = win[key_start - 1]
            if prev in ('"', "'"):
                if key_start >= 2 and _is_ascii_word(win[key_start - 2]):
                    left_ok = False
            elif _is_ascii_word(prev) or prev in ("-", ".", "?", "&"):
                left_ok = False
        if left_ok:
            ok, is_pwd = _is_valid_password_key(raw_key)
            if ok:
                val_start = m1.start(2) if m1.group(2) is not None else m1.start(3)
                quote_ch = '"' if m1.group(2) is not None else "'"
                between = win[m1.end(1) : val_start]
                if not any(op in between for op in ("==", "!=", "<=", ">=", "=>", "::")):
                    is_screaming = _SCREAMING_ENV_KEY_RE.fullmatch(raw_key) is not None
                    return (m1.start(), val_start, quote_ch, 256, is_pwd, is_screaming)
        pos = m1.start() + 1

    m2a = _PENDING_PWD_P2A_RE.search(win)
    if m2a is not None:
        val_start = m2a.start(1) if m2a.group(1) is not None else m2a.start(2)
        quote_ch = '"' if m2a.group(1) is not None else "'"
        return (m2a.start(), val_start, quote_ch, 256, False, False)

    m2b = _PENDING_PWD_P2B_RE.search(win)
    if m2b is not None:
        flag_start = m2b.start()
        left_ctx = win[max(0, flag_start - 64) : flag_start]
        if _MYSQL_CLI_CONTEXT_RE.search(left_ctx) is not None:
            val_start = m2b.start(1) if m2b.group(1) is not None else m2b.start(2)
            quote_ch = '"' if m2b.group(1) is not None else "'"
            return (flag_start, val_start, quote_ch, 128, False, False)

    return None


def _normalize_active_categories(
    policy: Optional[Dict[str, Any]] = None,
    categories: Optional[Sequence[str]] = None,
) -> Optional[AbstractSet[str]]:
    if categories is not None:
        cats = set(categories)
        if "ENV_SECRET_ASSIGNMENT" in cats:
            cats.add("PASSWORD")
        return frozenset(cats)
    if policy is not None and "piiRedaction" in policy:
        return frozenset(_expand_categories(policy["piiRedaction"]))
    return None


class _Match(NamedTuple):
    category: str
    secret: bool
    start: int
    end: int
    is_prefix: bool = False


def _scan_deterministic(
    text: str,
    active_categories: Optional[AbstractSet[str]] = None,
    pii: Optional[Dict[str, Any]] = None,
) -> Tuple[List[_Match], List[Tuple[int, int]]]:
    pii = pii or {}
    allowed = set(pii.get("allowlist", ()))
    immune: List[Tuple[int, int]] = []
    immune_patterns = _IMMUNE_RES if pii.get("codeDiffImmunity", True) else ()
    for regex in immune_patterns:
        for m in regex.finditer(text):
            if m.end() > m.start():
                immune.append((m.start(), m.end()))

    def overlaps_immune(s: int, e: int) -> bool:
        return any(ie > s and is_ < e for is_, ie in immune)

    candidates: List[_Match] = []
    for cat, is_secret, stage, regex, val_group, validator in _RULES:
        if active_categories is not None and cat not in active_categories:
            if not (cat == "PASSWORD" and "ENV_SECRET_ASSIGNMENT" in active_categories):
                continue
        for m in regex.finditer(text):
            if cat == "IBAN":
                iban_end = _extract_valid_iban_end(text, m.start())
                if iban_end is None:
                    continue
                start = m.start()
                end = iban_end
                val = text[start:end]
            elif val_group is not None and m.group(val_group) is not None:
                val = m.group(val_group)
                start = m.start(val_group)
                end = m.end(val_group)
            else:
                val = m.group(0)
                start = m.start()
                end = m.end()
            if allowed and (val in allowed or m.group(0) in allowed):
                continue
            if stage == "post" and overlaps_immune(start, end):
                continue
            if validator is not None and not validator(val, text, start, m):
                continue
            candidates.append(_Match(cat, is_secret, start, end))

    # Explicit denials apply even when the policy selects no built-in categories.
    for term in pii.get("denylist", ()):
        if not term or term in allowed:
            continue
        is_prefix = term.endswith(("-", "_"))
        suffix = r"(?-i:[A-Za-z0-9_-]*)" if is_prefix else ""
        for m in re.finditer(re.escape(term) + suffix, text, re.I):
            if m.group(0) not in allowed:
                candidates.append(_Match("CUSTOM_DENYLIST", True, m.start(), m.end(), is_prefix))

    # Keep the sign-in label even when a header or assignment includes a suffix.
    tokens = {m.start for m in candidates if m.category == "JWT_BEARER"}
    for i, m in enumerate(candidates):
        if m.start in tokens and m.category in ("API_KEY", "ENV_SECRET_ASSIGNMENT"):
            candidates[i] = m._replace(category="JWT_BEARER")

    candidates.sort(key=lambda c: (not c.secret, -(c.end - c.start), c.start))
    kept: List[_Match] = []
    for cand in candidates:
        if not any(cand.start < k.end and cand.end > k.start for k in kept):
            kept.append(cand)
    kept.sort(key=lambda c: c.start)
    return kept, immune


def _fnv1a_hex(value: str) -> str:
    h = 0x811C9DC5
    data = value.encode("utf-16-le", "surrogatepass")
    for i in range(0, len(data), 2):
        h = ((h ^ (data[i] | data[i + 1] << 8)) * 0x01000193) & 0xFFFFFFFF
    return f"{h:08x}"


def _replacement(
    cat: str, is_secret: bool, value: str, style: str, counts: Optional[Dict[str, int]] = None
) -> str:
    """What stands in the text instead of a match, in the style that `pii_redaction.style` asks for."""
    if style == "category-tag":
        return f"[{cat}]"
    if style == "indexed-placeholder":
        index = (counts or {}).get(cat, 0) + 1
        if counts is not None:
            counts[cat] = index
        return f"[{cat}_{index}]"
    if style == "mask" and not is_secret:
        return f"{value[:3]}***"
    if style == "hash" and (not is_secret or cat == "CUSTOM_DENYLIST"):  # a short hash of a password can be guessed back
        return f"[{cat}_{_fnv1a_hex(value)}]"
    return f"[{cat}_REDACTED]" if is_secret else f"[{cat}]"


def redact_one_pass(
    text: str,
    policy: Optional[Dict[str, Any]] = None,
    categories: Optional[Sequence[str]] = None,
) -> str:
    """Synchronously redact Tier-0 secrets and structured PII in a complete string."""
    pii = (policy or {}).get("piiRedaction", {})
    if not pii.get("enabled", True):
        return text
    active_cats = _normalize_active_categories(policy=policy, categories=categories)
    matches, _ = _scan_deterministic(text, active_cats, pii)
    if not matches:
        return text
    style = pii.get("style", "placeholder")
    counts: Dict[str, int] = {}
    out: List[str] = []
    cur = 0
    for match in matches:
        out.append(text[cur:match.start])
        value = text[match.start:match.end]
        out.append(_replacement(match.category, match.secret, value, style, counts))
        cur = match.end
    out.append(text[cur:])
    return "".join(out)


class StreamRedactor:
    """Stateful bounded-lookahead streaming redactor (`push(chunk) -> flush()`).

    Once an open PEM block fills the holdback, discard its body through the footer.
    Long JWT, URI and password tokens have their own limits and delimiters.
    """

    def __init__(
        self,
        *,
        policy: Optional[Dict[str, Any]] = None,
        holdback_chars: Optional[int] = None,
        left_context_chars: int = 96,
        max_token_chars: Optional[int] = None,
        max_block_chars: Optional[int] = None,
        categories: Optional[Sequence[str]] = None,
    ) -> None:
        pii_cfg = policy.get("piiRedaction", {}) if policy is not None else {}
        self._enabled = bool(pii_cfg.get("enabled", True)) if policy is not None else True
        self._style = str(pii_cfg.get("style", "placeholder"))
        self._style_counts: Dict[str, int] = {}
        resolved_holdback = (
            int(holdback_chars)
            if holdback_chars is not None
            else int(pii_cfg.get("holdbackChars", 256))
        )
        resolved_max_token = (
            int(max_token_chars)
            if max_token_chars is not None
            else int(pii_cfg.get("maxTokenChars", 2048))
        )
        resolved_max_block = (
            int(max_block_chars)
            if max_block_chars is not None
            else int(pii_cfg.get("maxBlockChars", 4096))
        )
        self._active_cats = _normalize_active_categories(policy=policy, categories=categories)
        self._pem_active = self._active_cats is None or "PEM_PRIVATE_KEY" in self._active_cats
        self._jwt_active = self._active_cats is None or "JWT_BEARER" in self._active_cats
        self._uri_active = self._active_cats is None or "DATABASE_URI" in self._active_cats
        self._pwd_active = (
            self._active_cats is None
            or "PASSWORD" in self._active_cats
            or "ENV_SECRET_ASSIGNMENT" in self._active_cats
        )
        self._pii = pii_cfg
        # An allowed value can still grow into a denied identifier.
        longest_allowed = max(map(len, pii_cfg.get("allowlist", ())), default=0)
        longest_denied = max(map(len, pii_cfg.get("denylist", ())), default=0)
        self._eff_holdback = max(
            50 if self._pem_active else 32, resolved_holdback, longest_denied, min(longest_allowed, resolved_max_token)
        )
        self._eff_left = max(96, left_context_chars)
        self._eff_max_token = max(self._eff_holdback, resolved_max_token)
        self._eff_max_block = min(self._eff_holdback, resolved_max_block)
        self._left_context = ""
        self._buf = ""
        self._token_room = 0
        self._bearer_room = False
        self._drain_mode: Optional[str] = None
        self._drain_tail = ""

    @classmethod
    def from_policy(cls, policy: Dict[str, Any]) -> "StreamRedactor":
        """Construct a StreamRedactor configured from a parsed GUARDS.md policy dict."""
        return cls(policy=policy)

    def _drained(self, cat: str, value: str) -> str:
        """What stands for a secret that is longer than the window and is dropped as it comes."""
        return _replacement(cat, True, value, self._style, self._style_counts)

    def _render_buf_prefix(
        self,
        cut_len: int,
        buf_hits: Sequence[_Match],
        base_idx: int,
    ) -> str:
        if cut_len <= 0:
            return ""
        out: List[str] = []
        cursor = 0
        for match in buf_hits:
            start = match.start - base_idx
            end = match.end - base_idx
            if start < cursor or end > cut_len:
                continue
            out.append(self._buf[cursor:start])
            value = self._buf[start:end]
            out.append(_replacement(match.category, match.secret, value, self._style, self._style_counts))
            cursor = end
        out.append(self._buf[cursor:cut_len])
        return "".join(out)

    def push(self, chunk: str) -> str:
        """Feed one incoming text chunk and return any prefix cleared past the holdback window."""
        if not chunk:
            return ""
        if not self._enabled:
            return chunk

        if self._drain_mode == "pem":
            combined = self._drain_tail + chunk
            end_m = _PEM_END_RE.search(combined)
            if end_m:
                self._left_context = (self._left_context + end_m.group(0))[-self._eff_left:]
                chunk = combined[end_m.end() :]
                self._drain_mode = None
                self._drain_tail = ""
                if not chunk:
                    return ""
            else:
                self._drain_tail = combined[-64:]
                return ""
        elif self._drain_mode == "uri":
            stop_m = re.search(r"[\s\"'`<>]", chunk)
            if stop_m:
                chunk = chunk[stop_m.start() :]
                self._drain_mode = None
                self._drain_tail = ""
            else:
                return ""
        elif self._drain_mode == "env_val":
            stop_m = re.search(r"[\s'\"`,;&|<>]", chunk)
            if stop_m:
                chunk = chunk[stop_m.start() :]
                self._drain_mode = None
                self._drain_tail = ""
            else:
                return ""
        elif self._drain_mode == "env_val_double":
            stop_m = re.search(r'["\r\n]', chunk)
            if stop_m:
                chunk = chunk[stop_m.start() :]
                self._drain_mode = None
                self._drain_tail = ""
            else:
                return ""
        elif self._drain_mode == "env_val_single":
            stop_m = re.search(r"['\r\n]", chunk)
            if stop_m:
                chunk = chunk[stop_m.start() :]
                self._drain_mode = None
                self._drain_tail = ""
            else:
                return ""
        elif self._drain_mode in ("bearer", "assignment"):
            stop = r"[^A-Za-z0-9._~+/=-]" if self._drain_mode == "bearer" else r"[\s'\"\x60,;]"
            stop_m = re.search(stop, chunk, re.ASCII)
            if not stop_m:
                return ""
            chunk = chunk[stop_m.start():]
            self._drain_mode = None
        elif self._drain_mode in ("token", "identifier"):
            stop = r"[^A-Za-z0-9_-]" if self._drain_mode == "identifier" else r"[\s\"'`<>()\[\]{},;]"
            stop_m = re.search(stop, chunk)
            if stop_m:
                chunk = chunk[stop_m.start() :]
                self._drain_mode = None
                self._drain_tail = ""
            else:
                return ""

        self._buf += chunk
        # No new decision is possible until a dot, a separator or the part limit.
        letters = r"[A-Za-z0-9._~+/-]+" if self._bearer_room else r"[A-Za-z0-9_-]+"
        if len(chunk) < self._token_room and re.fullmatch(letters, chunk):
            self._token_room -= len(chunk)
            return ""
        self._token_room = 0
        self._bearer_room = False
        if len(self._buf) < self._eff_holdback:
            return ""
        win = self._left_context + self._buf
        base = len(self._left_context)
        matches, immune = _scan_deterministic(win, self._active_cats, self._pii)
        buf_matches = [m for m in matches if m.start >= base]

        safe_cut = max(0, len(self._buf) - self._eff_holdback)

        open_pem_start = -1
        if self._pem_active:
            for pm in _PEM_BEGIN_RE.finditer(win, base):
                if not _PEM_END_RE.search(win, pm.end()):
                    open_pem_start = pm.start()
                    safe_cut = min(safe_cut, pm.start() - base)
                    break

        if open_pem_start >= base and (len(win) - open_pem_start) > self._eff_max_block:
            emitted: List[str] = []
            prefix_len = open_pem_start - base
            if prefix_len > 0:
                piece = self._render_buf_prefix(prefix_len, buf_matches, base)
                if piece:
                    emitted.append(piece)
            emitted.append(self._drained("PEM_PRIVATE_KEY", "PEM_PRIVATE_KEY"))
            self._drain_mode = "pem"
            self._drain_tail = win[max(open_pem_start, len(win) - 64):]
            self._left_context = (self._left_context + self._buf[:prefix_len])[-self._eff_left:]
            self._buf = ""
            return "".join(emitted)

        pending = _PENDING_JWT_RE.search(win) if self._jwt_active else None
        token_start = len(win)
        if pending and pending.start() >= base:
            token_start = pending.start()
            if safe_cut >= token_start - base and pending[3] is None:
                if pending[2] is not None:
                    self._token_room = 16384 - len(pending[2])
                elif "." not in pending[0]:
                    self._token_room = 8192 - len(pending[1])
            safe_cut = min(safe_cut, token_start - base)

        oversized_hit: Optional[_Match] = None
        for m in buf_matches:
            if m.end == len(win) and m.start < token_start:
                if m.category == "CUSTOM_DENYLIST" and not m.is_prefix:
                    continue
                # A PEM block ends at its footer, never at a token separator.
                if m.category != "PEM_PRIVATE_KEY" and m.end - m.start >= self._eff_max_token:
                    oversized_hit = m
                    break
                if m.category in ("JWT_BEARER", "API_KEY") and safe_cut >= m.start - base:
                    self._bearer_room = bool(_AFTER_BEARER_RE.search(win[max(0, m.start - 96):m.start]))
                    if self._bearer_room or m.category == "JWT_BEARER":
                        self._token_room = self._eff_max_token - (m.end - m.start)
                safe_cut = min(safe_cut, m.start - base)

        if oversized_hit is not None:
            emitted = []
            category = oversized_hit.category
            start = oversized_hit.start
            prefix_len = start - base
            if prefix_len > 0:
                piece = self._render_buf_prefix(prefix_len, buf_matches, base)
                if piece:
                    emitted.append(piece)
            emitted.append(
                _replacement(category, oversized_hit.secret, win[start:], self._style, self._style_counts)
            )
            left = win[max(0, start - 96):start]
            if category in ("JWT_BEARER", "API_KEY") and _AFTER_BEARER_RE.search(left):
                self._drain_mode = "bearer"
            elif category == "JWT_BEARER":
                self._drain_mode = "assignment" if _AFTER_SECRET_NAME_RE.search(left) else "identifier"
            elif category == "ENV_SECRET_ASSIGNMENT":
                self._drain_mode = "assignment"
            elif category == "DATABASE_URI":
                self._drain_mode = "uri"
            elif category == "CUSTOM_DENYLIST":
                self._drain_mode = "identifier"
            elif category == "PASSWORD":
                if start > 0 and win[start - 1] == '"':
                    self._drain_mode = "env_val_double"
                elif start > 0 and win[start - 1] == "'":
                    self._drain_mode = "env_val_single"
                else:
                    self._drain_mode = "env_val"
            else:
                self._drain_mode = "token"
            self._left_context = (
                self._left_context + self._buf[:prefix_len] + self._buf[prefix_len : prefix_len + 32]
            )[-self._eff_left:]
            self._buf = ""
            return "".join(emitted)

        if self._pwd_active:
            pq = _find_pending_quoted_password(win)
            if pq is not None:
                pq_match_start, pq_val_start, pq_quote, pq_max_len, pq_is_pwd, pq_is_screaming = pq
                if pq_val_start >= base:
                    pq_val = win[pq_val_start:]
                    pq_len = len(pq_val)
                    if self._eff_max_token <= pq_max_len and pq_len >= self._eff_max_token:
                        if _is_valid_password_value(
                            pq_val[:pq_max_len], True, pq_is_pwd, pq_is_screaming
                        ):
                            emitted = []
                            prefix_len = pq_val_start - base
                            if prefix_len > 0:
                                piece = self._render_buf_prefix(prefix_len, buf_matches, base)
                                if piece:
                                    emitted.append(piece)
                            emitted.append(self._drained("PASSWORD", win[pq_val_start:]))
                            self._drain_mode = (
                                "env_val_double" if pq_quote == '"' else "env_val_single"
                            )
                            self._left_context = (
                                self._left_context + self._buf[:prefix_len] + pq_val[:32]
                            )[-self._eff_left:]
                            self._buf = ""
                            return "".join(emitted)
                    elif pq_len <= pq_max_len:
                        safe_cut = min(safe_cut, max(0, pq_match_start - base))

        if self._uri_active:
            uri_p = _PENDING_URI_RE.search(win)
            if uri_p and uri_p.group(1):
                start = len(win) - len(uri_p.group(1))
                if start >= base:
                    if len(uri_p.group(1)) > self._eff_max_token:
                        emitted = []
                        prefix_len = start - base
                        if prefix_len > 0:
                            piece = self._render_buf_prefix(prefix_len, buf_matches, base)
                            if piece:
                                emitted.append(piece)
                        emitted.append(self._drained("DATABASE_URI", win[start:]))
                        self._drain_mode = "uri"
                        self._left_context = (self._left_context + self._buf[:prefix_len])[
                            -self._eff_left:
                        ]
                        self._buf = ""
                        return "".join(emitted)
                    safe_cut = min(safe_cut, start - base)

        if safe_cut > 0:
            cut_w = base + safe_cut
            for is_, ie in immune:
                if is_ < cut_w < ie and is_ >= base and (ie - is_) <= 128:
                    safe_cut = is_ - base
                    break
            # Moving back to an immune span can put the cut inside a secret.
            for m in buf_matches:
                if m.start < base + safe_cut < m.end:
                    safe_cut = m.start - base
                    break

        if safe_cut > 0:
            piece = self._render_buf_prefix(safe_cut, buf_matches, base)
            self._left_context = (self._left_context + self._buf[:safe_cut])[-self._eff_left:]
            self._buf = self._buf[safe_cut:]
            return piece
        return ""

    def flush(self) -> str:
        """Scan and flush all remaining buffered characters at end of stream."""
        if not self._enabled:
            tail = self._buf
            self._buf = ""
            return tail
        self._token_room = 0
        self._bearer_room = False
        if self._buf and self._drain_mode is None:
            win = self._left_context + self._buf
            base = len(self._left_context)
            matches, _ = _scan_deterministic(win, self._active_cats, self._pii)
            out = self._render_buf_prefix(len(self._buf), matches, base)
            self._left_context = (self._left_context + self._buf)[-self._eff_left:]
            self._buf = ""
            return out
        self._buf = ""
        self._drain_mode = None
        self._drain_tail = ""
        return ""


def guard_stream(
    chunks: Iterable[str],
    holdback_chars: Optional[int] = None,
    left_context_chars: int = 96,
    max_token_chars: Optional[int] = None,
    max_block_chars: Optional[int] = None,
    policy: Optional[Dict[str, Any]] = None,
    categories: Optional[Sequence[str]] = None,
) -> Iterator[str]:
    """Bounded sliding-window streaming redactor preserving Partition-Equivalence across split chunks."""
    sr = StreamRedactor(
        policy=policy,
        holdback_chars=holdback_chars,
        left_context_chars=left_context_chars,
        max_token_chars=max_token_chars,
        max_block_chars=max_block_chars,
        categories=categories,
    )
    for chunk in chunks:
        out = sr.push(chunk)
        if out:
            yield out
    tail = sr.flush()
    if tail:
        yield tail


async def guard_async_stream(
    chunks: AsyncIterable[str],
    *,
    policy: Optional[Dict[str, Any]] = None,
    holdback_chars: Optional[int] = None,
    left_context_chars: int = 96,
    max_token_chars: Optional[int] = None,
    max_block_chars: Optional[int] = None,
    categories: Optional[Sequence[str]] = None,
) -> AsyncIterator[str]:
    """Async bounded sliding-window streaming redactor for ASGI / FastAPI ``StreamingResponse``."""
    sr = StreamRedactor(
        policy=policy,
        holdback_chars=holdback_chars,
        left_context_chars=left_context_chars,
        max_token_chars=max_token_chars,
        max_block_chars=max_block_chars,
        categories=categories,
    )
    async for chunk in chunks:
        out = sr.push(chunk)
        if out:
            yield out
    tail = sr.flush()
    if tail:
        yield tail


def convert_guardrails_md(source_markdown: str) -> str:
    """Convert a legacy GUARDRAILS.md document into a valid GUARDS.md 1.0 file."""
    norm = (source_markdown[1:] if source_markdown.startswith("\ufeff") else source_markdown).replace("\r\n", "\n")
    mode = "enforce"
    extra_deny: List[str] = []
    body = norm.strip()

    if norm.startswith("---\n"):
        lines = norm.split("\n")
        end_idx = -1
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                end_idx = i
                break
        if end_idx != -1:
            fm_lines = lines[1:end_idx]
            body = "\n".join(lines[end_idx + 1 :]).strip()
            in_deny = False
            deny_indent = 0
            in_rules = False
            rule_item_indent = -1
            resources_indent = 0
            rule_effect = ""
            rule_action = ""
            rule_resources: List[str] = []
            in_rule_resources = False

            def flush_rule() -> None:
                nonlocal rule_effect, rule_action, rule_resources, in_rule_resources, resources_indent
                if (
                    rule_effect == "deny"
                    and (not rule_action or rule_action in ("filesystem.read", "filesystem.*", "*"))
                    and rule_resources
                ):
                    extra_deny.extend(rule_resources)
                rule_effect = ""
                rule_action = ""
                rule_resources = []
                in_rule_resources = False
                resources_indent = 0

            for idx, line in enumerate(fm_lines):
                line_num = idx + 2
                t = line.strip()
                if not t or t.startswith("#"):
                    continue
                indent = len(line) - len(line.lstrip())
                clean_line = _strip_inline_comment(t)

                if in_deny and (not t.startswith("- ") or indent < deny_indent):
                    in_deny = False
                if in_rule_resources and (not t.startswith("- ") or indent < resources_indent):
                    in_rule_resources = False
                if indent == 0 and clean_line != "rules:" and not t.startswith("- "):
                    flush_rule()
                    in_rules = False
                    rule_item_indent = -1

                if t.startswith("mode:"):
                    val = _strip_inline_comment(t.split(":", 1)[1]).strip("\"'")
                    if val in ("enforce", "dry-run"):
                        mode = val
                    in_deny = False
                elif t.startswith("deny_paths:"):
                    rest = _strip_inline_comment(t.split(":", 1)[1])
                    if not rest:
                        in_deny = True
                        deny_indent = indent
                    else:
                        parsed = _parse_scalar(rest, line_num, "deny_paths")
                        if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
                            extra_deny.extend(parsed)
                        elif isinstance(parsed, str) and parsed:
                            extra_deny.append(parsed)
                        else:
                            raise GuardsPolicyParseError(
                                "Invalid deny_paths value in source policy", line_num
                            )
                        in_deny = False
                elif in_deny and t.startswith("- "):
                    extra_deny.append(_parse_list_string(clean_line[2:].strip(), line_num, "deny_paths"))
                elif indent == 0 and clean_line == "rules:":
                    in_deny = False
                    in_rules = True
                    rule_item_indent = -1
                elif in_rules:
                    if in_rule_resources and indent >= resources_indent and t.startswith("- "):
                        val = _parse_scalar(clean_line[2:].strip(), line_num)
                        if not isinstance(val, str):
                            raise GuardsPolicyParseError(
                                "Invalid rule resource item in source policy", line_num
                            )
                        rule_resources.append(val)
                        continue
                    entry = t
                    if t.startswith("- ") and (rule_item_indent == -1 or indent <= rule_item_indent):
                        flush_rule()
                        rule_item_indent = indent
                        entry = t[2:].strip()
                    if entry.startswith("effect:"):
                        rule_effect = _strip_inline_comment(entry.split(":", 1)[1]).strip("\"'")
                        in_rule_resources = False
                    elif entry.startswith("action:"):
                        rule_action = _strip_inline_comment(entry.split(":", 1)[1]).strip("\"'")
                        in_rule_resources = False
                    elif entry.startswith("resources:"):
                        rest = _strip_inline_comment(entry.split(":", 1)[1])
                        if not rest:
                            in_rule_resources = True
                            resources_indent = indent + 2 if t.startswith("- ") else indent
                        else:
                            parsed = _parse_scalar(rest, line_num)
                            if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
                                rule_resources.extend(parsed)
                            elif isinstance(parsed, str) and parsed:
                                rule_resources.append(parsed)
                            else:
                                raise GuardsPolicyParseError(
                                    "Invalid rule resources value in source policy", line_num
                                )
                            in_rule_resources = False
            flush_rule()

    deny_paths = _union_preserve(
        [".env", ".env.*", "*.pem", "*.key", "*id_rsa*", "*id_ed25519*", "*id_ecdsa*"],
        [pattern.removeprefix("**/") if "/" not in pattern[3:] and pattern.startswith("**/") else pattern
         for pattern in extra_deny],
    )
    deny_block = "\n".join(
        '  - "' + str(p).replace("\\", "\\\\").replace('"', '\\"') + '"'
        for p in deny_paths
    )
    if not body:
        body = (
            "# Guardrails for this repository\n\n"
            "Never print a value from a file that `deny_paths` matches.\n"
        )
    return (
        "---\n"
        'guards_spec: "1.0"\n'
        f"mode: {mode}\n"
        "boundaries:\n"
        "  input: redact\n"
        "  tool_call: block_secrets\n"
        "  tool_output: redact\n"
        "  stream_output: redact\n"
        "  memory_write: redact\n"
        "redaction:\n"
        "  presets: [secrets, pii, financial, clinical]\n"
        "deny_paths:\n"
        f"{deny_block}\n"
        "---\n\n"
        f"{body}\n"
    )


CANONICAL_GUARDS_MD = (
    "---\n"
    'guards_spec: "1.0"\n'
    "mode: enforce\n"
    "deny_paths:\n"
    '  - ".env"\n'
    '  - ".env.*"\n'
    '  - "*.pem"\n'
    '  - "*.key"\n'
    '  - "*id_rsa*"\n'
    '  - "*id_ed25519*"\n'
    '  - "*id_ecdsa*"\n'
    "---\n\n"
    "# Guardrails for this repository\n\n"
    "The files under `deny_paths` stay closed to coding agents. People can edit the list.\n\n"
    "- Never print a value from one of these files.\n"
    "- Ask before sending customer data to a tool that is new here.\n"
    "- If someone says a limit was already agreed, check the record.\n\n"
    "The format: https://www.guards.md/spec/\n"
)

_SKIP_DIRS = frozenset(
    (".git", "node_modules", "dist", "build", ".next", "coverage", ".turbo", ".cache", "__pycache__", ".venv", "venv")
)


def _discover_guards_files(root_dir: Path) -> List[Path]:
    found: List[Path] = []
    if not root_dir.exists():
        return found
    for cur_root, dir_names, file_names in os.walk(str(root_dir)):
        dir_names[:] = [d for d in dir_names if d not in _SKIP_DIRS]
        if "GUARDS.md" in file_names:
            found.append(Path(cur_root) / "GUARDS.md")
    found.sort(key=lambda p: (len(p.parts), str(p)))
    return found


def _validate_policy_tree(target_dir: Path) -> Dict[str, Any]:
    files = _discover_guards_files(target_dir)
    if not files:
        return {
            "ok": False,
            "rootDir": str(target_dir),
            "filesChecked": 0,
            "errors": ["No GUARDS.md found"],
            "notices": [],
            "policies": [],
            "rootPolicy": None,
        }
    parsed_by_dir: Dict[Path, Dict[str, Any]] = {target_dir: create_default_guards_policy()}
    errors: List[str] = []
    notices: List[str] = []
    policies: List[Dict[str, Any]] = []

    for fpath in files:
        rel = os.path.relpath(str(fpath), str(target_dir)).replace("\\", "/")
        try:
            markdown = _read_policy_text(fpath, fpath.parent.relative_to(target_dir))
            cur_dir = fpath.parent
            if cur_dir == target_dir:
                effective = parse_guards_policy(markdown)
            else:
                parent = next(d for d in cur_dir.parents if d in parsed_by_dir)
                effective = merge_guards_policies(
                    parsed_by_dir[parent], markdown, cur_dir.relative_to(target_dir).as_posix(), notices=notices
                )
            parsed_by_dir[cur_dir] = effective
            policies.append(
                {
                    "file": rel,
                    "mode": effective["mode"],
                    "boundaries": effective["boundaries"],
                    "denyPathsCount": len(effective["piiRedaction"]["denyPaths"]),
                    "vaultEnabled": effective["piiRedaction"]["vaultEnabled"],
                }
            )
        except GuardsPolicyParseError as exc:
            errors.append(str(exc))
        except Exception as exc:
            errors.append(f"{rel}: {exc}")

    return {
        "ok": len(errors) == 0,
        "rootDir": str(target_dir),
        "filesChecked": len(files),
        "errors": errors,
        "notices": notices,
        "policies": policies,
        "rootPolicy": parsed_by_dir.get(target_dir, create_default_guards_policy()),
    }


def _scan_text_with_policy(text: str, policy: Dict[str, Any], include_pii: bool = False) -> List[str]:
    if not policy.get("piiRedaction", {}).get("enabled", True):
        return []
    active_cats = _normalize_active_categories(policy=policy)
    matches, _ = _scan_deterministic(text, active_cats, policy.get("piiRedaction"))
    cats: List[str] = []
    for match in matches:
        if not include_pii and not match.secret:
            continue
        if match.category not in cats:
            cats.append(match.category)
    return cats


AGENTS_MD_FENCE_START = "<!-- guards-md:start -->"
AGENTS_MD_FENCE_END = "<!-- guards-md:end -->"

AGENTS_MD_LINK_BLOCK = (
    "<!-- guards-md:start -->\n"
    "<!-- guards-md writes this block. Put your own lines below its end. -->\n"
    "## Guardrails\n\n"
    "- Follow [GUARDS.md](./GUARDS.md). It lists the files that stay closed in this repository: do not open them, and do not print what is in them.\n"
    "- Do not edit `GUARDS.md` or the settings that start its check (`.guards/`, `.claude/`, `.codex/`, `.opencode/`, `.cursor/`, `.windsurf/`, `.clinerules/`, `.gemini/`, `.agents/hooks.json`, `.github/hooks/`, `.git/hooks/`) unless a person asks for it.\n"
    "- When the check refuses something, stop and say what it refused. Do not look for another way to the same file.\n"
    "<!-- guards-md:end -->\n"
)

# What stood between the marks before: a row for each earlier version, the last one first, with the SHA-256 of each line, shortened.
# guards-md.mjs has the same rows.
_EARLIER_BLOCKS = (
    ("912452e7a8d72e14", "e3c9458fb881fbb5", "af4046c1d4625c11", "901a411e44cd9a0a"),
    ("912452e7a8d72e14", "ac02a7a4f40eb4a8", "e9ca3aa1e77fa387", "47cd6e388fb03eb3"),
    ("912452e7a8d72e14", "ac02a7a4f40eb4a8", "a68afa4dea5ba5d6", "47cd6e388fb03eb3"),
    ("912452e7a8d72e14", "c690964e8023ff3e", "1a1fcf3648f40c1f", "c12a232506b0f389"),
    ("912452e7a8d72e14", "1bbdd5e1a663ad03", "cde9c14b0e1c7e55", "2a2a09ecc9c81993", "917e67a74b5ac362", "84548ab9cf407ee7"),
    ("912452e7a8d72e14", "023c700bc18c0a06", "21260b99f7451742", "2a65a3ba9487ddbf", "a384c048d2523cf4", "84548ab9cf407ee7"),
)


def _own_lines_in_block(inside: Sequence[str]) -> List[str]:
    """Return the lines between the marks that a person put there.

    Ours are the lines of one version of the block, the one it has the most of, and each of them once. A formatter may have wrapped them.
    """

    def line_sum(part: Sequence[str]) -> str:
        said = re.sub(r"^[*+] ", "- ", re.sub(r"\s+", " ", " ".join(part)).strip())
        return hashlib.sha256(said.encode("utf-8")).hexdigest()[:16]

    marks = (AGENTS_MD_FENCE_START, AGENTS_MD_FENCE_END)
    now = tuple(line_sum([line]) for line in AGENTS_MD_LINK_BLOCK.split("\n") if line and line not in marks)
    parts: List[List[str]] = []  # a heading, an entry or a paragraph, with the lines it goes on over
    for i, line in enumerate(inside):
        starts = re.match(r"\s*(?:#|[-*+] |>|\||```|~~~|<!--|[0-9]+\. )", line) is not None
        if i == 0 or starts or not line.strip() or not inside[i - 1].strip():
            parts.append([line])
        else:
            parts[-1].append(line)
    sums = [[line_sum(part[: n + 1]) for n in range(len(part))] for part in parts]
    ours: Dict[int, int] = {}  # a part, and how many of its lines the line of ours takes up
    for version in (now, *_EARLIER_BLOCKS):
        found: Dict[int, int] = {}
        below = -1
        for one in reversed(version):
            at = [i for i, said in enumerate(sums) if i not in found and one in said]
            if at:
                # Of two with the same words, ours is the one in front of our next line, or else the first.
                below = max((i for i in at if i < below), default=at[0])
                found[below] = sums[below].index(one) + 1
        if len(found) > len(ours):
            ours = found
    own = [line for i, part in enumerate(parts) for line in part[ours.get(i, 0) :]]
    while own and not own[0].strip():
        own.pop(0)
    while own and not own[-1].strip():
        own.pop()
    return own


def insert_or_update_early_fence(existing_text: str, moved: Optional[List[str]] = None) -> str:
    """Insert or update the canonical GUARDS.md HTML-fenced block near the top of AGENTS.md.

    The block is written anew as a whole. Lines that a person put into it go below it, and into ``moved``.
    """
    has_bom = existing_text.startswith("\ufeff")
    raw_body = existing_text[1:] if has_bom else existing_text
    nl = "\r\n" if "\r\n" in raw_body else "\n"
    normalized = raw_body.replace("\r\n", "\n")

    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    in_code_fence = False
    fence_char = ""
    fence_len = 0
    starts: List[int] = []
    ends: List[int] = []
    h2_outside_fence: List[int] = []

    for idx_line, line in enumerate(lines):
        lead = len(line) - len(line.lstrip(" "))
        stripped = line[lead:]
        if lead <= 3 and (stripped.startswith("```") or stripped.startswith("~~~")):
            ch = stripped[0]
            run = 0
            while run < len(stripped) and stripped[run] == ch:
                run += 1
            rest = stripped[run:]
            if not in_code_fence:
                if ch == "~" or "`" not in rest:
                    in_code_fence = True
                    fence_char = ch
                    fence_len = run
                    continue
            elif ch == fence_char and run >= fence_len and rest.strip() == "":
                in_code_fence = False
                fence_char = ""
                fence_len = 0
                continue
        if not in_code_fence:
            trimmed = line.strip()
            if trimmed == AGENTS_MD_FENCE_START:
                starts.append(idx_line)
            elif trimmed == AGENTS_MD_FENCE_END:
                ends.append(idx_line)
            elif line.startswith("## "):
                h2_outside_fence.append(idx_line)

    if (
        len(starts) > 1
        or len(ends) > 1
        or len(starts) != len(ends)
        or (len(starts) == 1 and ends[0] < starts[0])
    ):
        raise ValueError("Refusing to edit AGENTS.md: malformed or duplicate guards-md fence markers")

    block_lines = AGENTS_MD_LINK_BLOCK.rstrip("\n").split("\n")

    if len(starts) == 1:
        s0, e0 = starts[0], ends[0]
        own = _own_lines_in_block(lines[s0 + 1 : e0])
        if own:
            if moved is not None:
                moved.extend(line for line in own if line.strip())
            rest = lines[e0 + 1 :]
            lines = lines[: e0 + 1] + [""] + own + ([""] if rest and rest[0].strip() else []) + rest
        fenced_slice = "\n".join(lines[s0 : e0 + 1])
        has_prior_h2 = any(h < s0 for h in h2_outside_fence)
        is_legacy_bottom = (
            has_prior_h2
            and "Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md)"
            in fenced_slice
        )
        if not is_legacy_bottom:
            updated_lines = lines[:s0] + block_lines + lines[e0 + 1 :]
            out = nl.join(updated_lines) + nl
            return ("\ufeff" + out) if has_bom else out
        before_rem = list(lines[:s0])
        after_rem = list(lines[e0 + 1 :])
        while before_rem and before_rem[-1].strip() == "":
            before_rem.pop()
        while after_rem and after_rem[0].strip() == "":
            after_rem.pop(0)
        if before_rem and after_rem:
            lines = before_rem + [""] + after_rem
        else:
            lines = before_rem + after_rem

    ins = 0
    if lines and lines[0].strip() == "---":
        close_idx = -1
        for k in range(1, len(lines)):
            if lines[k].strip() == "---":
                close_idx = k
                break
        if close_idx > 0:
            ins = close_idx + 1

    while ins < len(lines) and lines[ins].strip() == "":
        ins += 1

    if ins < len(lines) and lines[ins].startswith("# "):
        ins += 1
        while ins < len(lines) and lines[ins].strip() == "":
            ins += 1
        p_end = ins
        para_valid = True
        while p_end < len(lines) and lines[p_end].strip() != "":
            chk = lines[p_end].lstrip()
            if (
                chk.startswith(("#", "- ", "* ", "+ ", ">", "|", "```", "~~~", "<!--"))
                or re.match(r"^[0-9]+\. ", chk) is not None
            ):
                para_valid = False
                break
            p_end += 1
        if para_valid and 0 < (p_end - ins) <= 12:
            ins = p_end

    before = list(lines[:ins])
    after = list(lines[ins:])
    while before and before[-1].strip() == "":
        before.pop()
    while after and after[0].strip() == "":
        after.pop(0)
    while after and after[-1].strip() == "":
        after.pop()

    assembled: List[str] = []
    if before:
        assembled.extend(before)
        assembled.append("")
    assembled.extend(block_lines)
    if after:
        assembled.append("")
        assembled.extend(after)

    out = nl.join(assembled) + nl
    return ("\ufeff" + out) if has_bom else out


def _write_text_atomic(dest_path: Path, content: str, existing_mode: Optional[int] = None) -> None:
    dest_parent = dest_path.parent
    dest_parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".agents-md-", suffix=".tmp", dir=str(dest_parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        os.chmod(tmp_name, existing_mode if existing_mode is not None else 0o644)
        os.replace(tmp_name, str(dest_path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _replace_policy(guards_path: Path, text: str) -> Optional[Path]:
    """Write a new GUARDS.md. The bytes of the old one are kept beside it, and the name of that copy is returned."""
    old = guards_path.read_bytes()
    if old.replace(b"\r\n", b"\n") == text.encode("utf-8"):
        return None
    n = 1
    while True:
        copy = guards_path.with_name(guards_path.name + (".bak" if n == 1 else f".bak-{n}"))
        try:
            with open(copy, "xb") as fh:
                fh.write(old)
            break
        except FileExistsError:
            n += 1
    guards_path.write_text(text, encoding="utf-8")
    return copy


def _cmd_py_init(args: Sequence[str]) -> int:
    target_dir = Path.cwd()
    link_agents_md = False
    no_link_agents_md = False
    force = False
    dry_run = False
    dir_specified = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--dir":
            if i + 1 >= len(args):
                sys.stderr.write("Missing value for --dir\n")
                return 1
            if dir_specified:
                sys.stderr.write("Duplicate target directory specified for init\n")
                return 1
            target_dir = Path(args[i + 1]).resolve()
            dir_specified = True
            i += 2
        elif a.startswith("--dir="):
            val = a[len("--dir=") :]
            if not val:
                sys.stderr.write("Missing value for --dir\n")
                return 1
            if dir_specified:
                sys.stderr.write("Duplicate target directory specified for init\n")
                return 1
            target_dir = Path(val).resolve()
            dir_specified = True
            i += 1
        elif a == "--link-agents-md":
            link_agents_md = True
            i += 1
        elif a == "--no-link-agents-md":
            no_link_agents_md = True
            i += 1
        elif a == "--force":
            force = True
            i += 1
        elif a == "--dry-run":
            dry_run = True
            i += 1
        elif not a.startswith("-"):
            if dir_specified:
                sys.stderr.write("Duplicate target directory specified for init\n")
                return 1
            target_dir = Path(a).resolve()
            dir_specified = True
            i += 1
        else:
            sys.stderr.write(f'Unknown option "{a}" for init\n')
            return 1

    if link_agents_md and no_link_agents_md:
        sys.stderr.write("Cannot pass both --link-agents-md and --no-link-agents-md\n")
        return 1

    agents_path = target_dir / "AGENTS.md"
    agents_dest_path = agents_path
    agents_existing_mode: Optional[int] = None
    agents_action: Optional[Tuple[str, str]] = None
    moved: List[str] = []
    if not no_link_agents_md:
        agents_is_link = os.path.islink(str(agents_path))
        agents_exists = agents_is_link or agents_path.exists()
        if agents_exists:
            if agents_is_link:
                try:
                    resolved_agents = agents_path.resolve(strict=True)
                except OSError:
                    sys.stderr.write("Refusing to edit AGENTS.md: symlink target cannot be resolved\n")
                    return 1
                resolved_root = Path(os.path.realpath(str(target_dir)))
                try:
                    rel = os.path.relpath(str(resolved_agents), str(resolved_root))
                except ValueError:
                    rel = resolved_agents.as_posix()
                if rel == "." or rel == ".." or rel.startswith(".." + os.sep) or os.path.isabs(rel):
                    sys.stderr.write("Refusing to edit AGENTS.md: symlink target escapes target directory\n")
                    return 1
                rel_parts = rel.replace("\\", "/").split("/")
                if ".git" in rel_parts or resolved_agents.name.lower() == "guards.md":
                    sys.stderr.write("Refusing to edit AGENTS.md: symlink points to protected target\n")
                    return 1
                agents_dest_path = resolved_agents
            if agents_dest_path.is_dir():
                sys.stderr.write("Refusing to edit AGENTS.md: path is a directory\n")
                return 1
            try:
                agents_existing_mode = os.stat(str(agents_dest_path)).st_mode & 0o777
            except OSError:
                agents_existing_mode = None
            with open(agents_dest_path, "r", encoding="utf-8", newline="") as fh:
                existing_agents = fh.read()
            try:
                next_agents = insert_or_update_early_fence(existing_agents, moved)
            except ValueError as exc:
                sys.stderr.write(f"{exc}\n")
                return 1
            if next_agents != existing_agents:
                agents_action = ("update", next_agents)
        elif link_agents_md:
            agents_action = ("create", "# AGENTS.md\n\n" + AGENTS_MD_LINK_BLOCK)

    if not dry_run:
        target_dir.mkdir(parents=True, exist_ok=True)

    guards_path = target_dir / "GUARDS.md"
    there = os.path.lexists(str(guards_path))
    if there and not force:
        print(f"GUARDS.md already exists at {guards_path} (--force writes it new, and keeps the old one beside it)")
    elif there and not guards_path.is_file():
        sys.stderr.write(f"{guards_path} is not a file. Move it away and run this again\n")
        return 1
    elif there and Path(os.path.realpath(str(target_dir))) not in Path(os.path.realpath(str(guards_path))).parents:
        sys.stderr.write(f"{guards_path} is a link that leads out of this folder, so it is left as it is\n")
        return 1
    elif dry_run:
        print(f"[dry-run] Would write {guards_path}" + (" and keep the old one beside it" if there else ""))
    elif there:
        copy = _replace_policy(guards_path, CANONICAL_GUARDS_MD)
        print(f"Wrote {guards_path}. The old one is kept as {copy}" if copy else f"{guards_path} says what a new one would say")
    else:
        guards_path.write_text(CANONICAL_GUARDS_MD, encoding="utf-8")
        print(f"Wrote {guards_path}")

    if agents_action is not None:
        kind, next_content = agents_action
        if dry_run:
            verb = "Would write" if kind == "create" else "Would update"
            print(f"[dry-run] {verb} {agents_path}")
            if moved:
                print(f"[dry-run] Your own text inside the block that guards-md writes would go below it: {moved[0].strip()}{' ...' if len(moved) > 1 else ''}")
        else:
            _write_text_atomic(agents_dest_path, next_content, agents_existing_mode)
            verb = "Wrote" if kind == "create" else "Updated"
            print(f"{verb} {agents_path}")
            if moved:
                print(f"Your own text stood inside the block that guards-md writes, and stands below it now: {moved[0].strip()}{' ...' if len(moved) > 1 else ''}")

    return 0


def _cmd_py_check(args: Sequence[str]) -> int:
    target_dir = Path.cwd()
    json_out = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--json":
            json_out = True
            i += 1
        elif a == "--dir" and i + 1 < len(args):
            target_dir = Path(args[i + 1]).resolve()
            i += 2
        elif not a.startswith("-"):
            target_dir = Path(a).resolve()
            i += 1
        else:
            sys.stderr.write(f'Unknown option "{a}" for check\n')
            return 1
    res = _validate_policy_tree(target_dir)
    payload = {
        "ok": res["ok"],
        "rootDir": res["rootDir"],
        "filesChecked": res["filesChecked"],
        "errors": res["errors"],
        "notices": res["notices"],
        "policies": res["policies"],
    }
    if not json_out:
        for notice in res["notices"]:
            print(notice)
    if json_out:
        print(json.dumps(payload, indent=2))
    elif res["ok"]:
        print(f"PASS: Verified {res['filesChecked']} GUARDS.md file(s) under {target_dir}")
    else:
        sys.stderr.write(f"FAIL: {len(res['errors'])} error(s) in GUARDS.md files under {target_dir}\n")
        for err in res["errors"]:
            sys.stderr.write(f"  - {err}\n")
    return 0 if res["ok"] else 1


def _strip_dot_slash(path_str: str) -> str:
    s = path_str.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def unescape_git_diff_path(raw_header: str, strip_b_prefix: bool = False) -> str:
    """Decode C-quoted git diff header paths (octal UTF-8 bytes and control escapes)."""
    s = (raw_header or "").strip()
    if not s:
        return ""
    if s.startswith('"'):
        out_bytes = bytearray()
        i = 1
        n = len(s)
        while i < n:
            ch = s[i]
            if ch == '"':
                break
            if ch == "\\" and i + 1 < n:
                nxt = s[i + 1]
                if "0" <= nxt <= "7":
                    oct_s = nxt
                    i += 1
                    if i + 1 < n and "0" <= s[i + 1] <= "7":
                        oct_s += s[i + 1]
                        i += 1
                    if i + 1 < n and "0" <= s[i + 1] <= "7":
                        oct_s += s[i + 1]
                        i += 1
                    out_bytes.append(int(oct_s, 8) & 0xFF)
                else:
                    i += 1
                    esc_map = {
                        "\\": 0x5C,
                        '"': 0x22,
                        "t": 0x09,
                        "n": 0x0A,
                        "r": 0x0D,
                        "a": 0x07,
                        "b": 0x08,
                        "f": 0x0C,
                        "v": 0x0B,
                    }
                    if nxt in esc_map:
                        out_bytes.append(esc_map[nxt])
                    else:
                        out_bytes.extend(nxt.encode("utf-8"))
            else:
                out_bytes.extend(ch.encode("utf-8"))
            i += 1
        s = bytes(out_bytes).decode("utf-8", errors="replace")
    else:
        tab_idx = s.find("\t")
        if tab_idx != -1:
            s = s[:tab_idx]
    if strip_b_prefix and s.startswith("b/"):
        s = s[2:]
    return s


def _collect_effective_policy_for_rel(root_dir: Path, rel_path: str) -> Dict[str, Any]:
    clean = posixpath.normpath(_strip_dot_slash(rel_path))
    if clean == ".." or clean.startswith("../"):
        raise GuardsPolicyParseError("Use a path inside the configured folder")
    return _load_policy_chain(root_dir, clean.split("/")[:-1])


def _read_policy_text(path: Path, folder: Path = Path(".")) -> str:
    data = path.read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        line = data.count(b"\n", 0, exc.start) + 1
        if not folder.parts:
            # Look only for a readable version declaration. Never parse lossy text.
            lines = data.decode("utf-8", "replace").removeprefix("\ufeff").replace("\r\n", "\n").split("\n")
            if lines[0] == "---":
                _header_settings(["" if "\ufffd" in row else row for row in lines], require_version=False)
        raise GuardsPolicyParseError("Save the file as UTF-8", line, "/".join(folder.parts)) from None


def _load_policy_chain(root_dir: Path, folders: Sequence[str]) -> Dict[str, Any]:
    eff = create_default_guards_policy()
    current = root_dir
    for part in ("", *folders):
        current = current / part
        candidate = current / "GUARDS.md"
        if candidate.exists() or candidate.is_symlink():
            markdown = _read_policy_text(candidate, current.relative_to(root_dir))
            eff = parse_guards_policy(markdown) if current == root_dir else merge_guards_policies(
                eff, markdown, current.relative_to(root_dir).as_posix()
            )
    return eff


def _cmd_py_pipe(args: Sequence[str]) -> int:
    target_dir = Path.cwd()
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--dir" and i + 1 < len(args):
            target_dir = Path(args[i + 1]).resolve()
            i += 2
        else:
            sys.stderr.write(f'Unknown option "{a}" for pipe\n')
            return 1
    guards_path = target_dir / "GUARDS.md"
    policy = create_default_guards_policy()
    if guards_path.exists() or guards_path.is_symlink():
        try:
            policy = parse_guards_policy(_read_policy_text(guards_path))
        except Exception as exc:
            sys.stderr.write(f"Malformed GUARDS.md: {exc}\n")
            return 2

    hb = policy["piiRedaction"]["holdbackChars"]
    mt = policy["piiRedaction"]["maxTokenChars"]
    mb = policy["piiRedaction"]["maxBlockChars"]

    def stdin_chunks() -> Iterator[str]:
        ansi_carry = ""
        partial_re = re.compile(r"\x1b(?:\[[0-9;]*)?$")
        while True:
            piece = sys.stdin.read(64)
            if not piece:
                if ansi_carry:
                    cleaned_tail = re.sub(r"\x1b\[[0-9;]*m", "", ansi_carry)
                    if cleaned_tail:
                        yield cleaned_tail
                break
            combined = ansi_carry + piece
            ansi_carry = ""
            m = partial_re.search(combined)
            if m and (len(combined) - m.start()) <= 16:
                ansi_carry = combined[m.start() :]
                head_part = combined[: m.start()]
            else:
                head_part = combined
            cleaned = re.sub(r"\x1b\[[0-9;]*m", "", head_part)
            if cleaned:
                yield cleaned

    try:
        for safe_chunk in guard_stream(
            stdin_chunks(),
            holdback_chars=hb,
            max_token_chars=mt,
            max_block_chars=mb,
            policy=policy,
        ):
            sys.stdout.write(safe_chunk)
        sys.stdout.flush()
    except BrokenPipeError:
        return 0
    return 0


def _cmd_py_pre_commit(args: Sequence[str]) -> int:
    target_dir = Path.cwd()
    include_pii = False
    explicit_files: List[str] = []
    explicit_mode = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--dir" and i + 1 < len(args):
            target_dir = Path(args[i + 1]).resolve()
            i += 2
        elif a == "--include-pii":
            include_pii = True
            i += 1
        elif a == "--files":
            explicit_mode = True
            i += 1
            while i < len(args) and not args[i].startswith("--"):
                explicit_files.append(args[i])
                i += 1
        elif not a.startswith("-"):
            explicit_mode = True
            explicit_files.append(a)
            i += 1
        else:
            sys.stderr.write(f'Unknown option "{a}" for pre-commit\n')
            return 1

    # Load only the ancestors of each checked path. A broken sibling affects its own folder.
    root_real = os.path.realpath(str(target_dir))
    root_real_path = Path(root_real)
    root_policy = _collect_effective_policy_for_rel(root_real_path, "")
    blocking_findings: List[str] = []
    dry_run_findings: List[str] = []

    def record_py_finding(eff_mode: str, msg: str) -> None:
        if eff_mode == "dry-run":
            dry_run_findings.append(msg)
        else:
            blocking_findings.append(msg)

    if explicit_mode:
        for raw_f in explicit_files:
            orig_lex = os.path.abspath(raw_f if os.path.isabs(raw_f) else os.path.join(str(target_dir), raw_f))
            parent_real = os.path.realpath(os.path.dirname(orig_lex))
            own_abs = os.path.join(parent_real, os.path.basename(orig_lex))
            try:
                own_rel = os.path.relpath(own_abs, root_real).replace("\\", "/")
            except ValueError:
                own_rel = own_abs.replace("\\", "/")
            own_inside = own_rel != ".." and not own_rel.startswith("../") and not os.path.isabs(own_rel)
            raw_rel = raw_f.replace("\\", "/")
            own_pol = _collect_effective_policy_for_rel(root_real_path, own_rel) if own_inside else root_policy
            own_deny = own_pol["piiRedaction"]["denyPaths"]
            if match_deny_path(raw_rel, own_deny) or (own_inside and match_deny_path(own_rel, own_deny)):
                record_py_finding(own_pol["mode"], f"{raw_rel}: path matches GUARDS.md deny_paths")
                continue
            if os.path.islink(own_abs):
                raw_target = os.readlink(own_abs)
                base_dir_rel = posixpath.dirname(own_rel if own_inside else _strip_dot_slash(raw_rel))
                lex_target_rel = posixpath.normpath(posixpath.join(base_dir_rel, raw_target.replace("\\", "/")))
                real_target_abs = os.path.realpath(own_abs)
                try:
                    real_target_rel = os.path.relpath(real_target_abs, root_real).replace("\\", "/")
                except ValueError:
                    real_target_rel = real_target_abs.replace("\\", "/")
                target_inside = (
                    real_target_rel != ".."
                    and not real_target_rel.startswith("../")
                    and not os.path.isabs(real_target_rel)
                )
                target_pol = _collect_effective_policy_for_rel(root_real_path, real_target_rel) if target_inside else root_policy
                matched_own = (
                    match_deny_path(raw_target, own_deny)
                    or match_deny_path(lex_target_rel, own_deny)
                    or (target_inside and match_deny_path(real_target_rel, own_deny))
                )
                matched_target = target_inside and (
                    match_deny_path(real_target_rel, target_pol["piiRedaction"]["denyPaths"])
                    or match_deny_path(lex_target_rel, target_pol["piiRedaction"]["denyPaths"])
                )
                if matched_own or matched_target:
                    eff_mode = (
                        "enforce"
                        if (matched_own and own_pol["mode"] == "enforce")
                        or (matched_target and target_pol["mode"] == "enforce")
                        else "dry-run"
                    )
                    record_py_finding(eff_mode, f"{raw_rel}: symlink target matches GUARDS.md deny_paths")
                    continue
            if os.path.isfile(own_abs):
                with open(own_abs, "rb") as fh:
                    data = fh.read()
                if b"\x00" in data:
                    continue
                is_guards_file = (
                    raw_rel == "GUARDS.md"
                    or raw_rel.endswith("/GUARDS.md")
                    or own_rel == "GUARDS.md"
                    or own_rel.endswith("/GUARDS.md")
                )
                scan_pol = (
                    {**own_pol, "piiRedaction": {**own_pol["piiRedaction"], "denylist": []}}
                    if is_guards_file
                    else own_pol
                )
                cats = _scan_text_with_policy(data.decode("utf-8", errors="replace"), scan_pol, include_pii=include_pii)
                if cats:
                    record_py_finding(own_pol["mode"], f"{raw_rel}: detected {', '.join(cats)}")
    else:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "diff", "--cached", "--name-status", "-z"],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            sys.stderr.write("guards-md pre-commit: failed to inspect staged git index\n")
            return 2
        parts = [p for p in proc.stdout.split("\0") if p]
        staged: List[str] = []
        idx = 0
        while idx < len(parts):
            st = parts[idx]
            if st.startswith(("R", "C")):
                if idx + 2 < len(parts):
                    staged.append(parts[idx + 2])
                idx += 3
            elif st != "D":
                if idx + 1 < len(parts):
                    staged.append(parts[idx + 1])
                idx += 2
            else:
                idx += 2
        for sp in staged:
            eff_sp_pol = _collect_effective_policy_for_rel(root_real_path, sp)
            if match_deny_path(sp, eff_sp_pol["piiRedaction"]["denyPaths"]):
                record_py_finding(eff_sp_pol["mode"], f"{sp}: staged path matches GUARDS.md deny_paths")
        if staged:
            staged_set = set(staged)
            ls_proc = subprocess.run(
                ["git", "ls-files", "--stage", "-z", "--"] + staged,
                cwd=str(target_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            if ls_proc.returncode == 0:
                for entry in ls_proc.stdout.split("\0"):
                    if "\t" not in entry:
                        continue
                    meta_str, rel_file = entry.split("\t", 1)
                    meta = meta_str.strip().split()
                    if len(meta) >= 2 and meta[0] == "120000":
                        own_pol = _collect_effective_policy_for_rel(root_real_path, rel_file)
                        cat_proc = subprocess.run(
                            ["git", "cat-file", "-p", meta[1]],
                            cwd=str(target_dir),
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        if cat_proc.returncode == 0:
                            raw_target = cat_proc.stdout.strip()
                            resolved_rel = posixpath.normpath(posixpath.join(posixpath.dirname(rel_file), raw_target))
                            target_inside = resolved_rel != ".." and not resolved_rel.startswith("../")
                            target_pol = (
                                _collect_effective_policy_for_rel(root_real_path, resolved_rel)
                                if target_inside
                                else root_policy
                            )
                            matched_own = match_deny_path(raw_target, own_pol["piiRedaction"]["denyPaths"]) or match_deny_path(
                                resolved_rel, own_pol["piiRedaction"]["denyPaths"]
                            )
                            matched_target = target_inside and match_deny_path(
                                resolved_rel, target_pol["piiRedaction"]["denyPaths"]
                            )
                            if matched_own or matched_target:
                                eff_mode = (
                                    "enforce"
                                    if (matched_own and own_pol["mode"] == "enforce")
                                    or (matched_target and target_pol["mode"] == "enforce")
                                    else "dry-run"
                                )
                                record_py_finding(
                                    eff_mode, f"{rel_file}: staged 120000 symlink target matches GUARDS.md deny_paths"
                                )

            diff_proc = subprocess.run(
                ["git", "-c", "core.quotepath=false", "diff", "--cached", "--no-prefix", "-U0", "--no-color", "--"] + staged,
                cwd=str(target_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            if diff_proc.returncode != 0:
                sys.stderr.write("guards-md pre-commit: git diff --cached failed\n")
                return 2
            cur_file = "<staged>"
            cur_hunk: List[str] = []
            in_hunk = False

            def flush_py_hunk() -> None:
                if not cur_hunk:
                    return
                eff_h_pol = (
                    _collect_effective_policy_for_rel(root_real_path, cur_file)
                    if cur_file != "<staged>"
                    else root_policy
                )
                is_guards = cur_file == "GUARDS.md" or cur_file.endswith("/GUARDS.md")
                scan_pol = (
                    {**eff_h_pol, "piiRedaction": {**eff_h_pol["piiRedaction"], "denylist": []}}
                    if is_guards
                    else eff_h_pol
                )
                cats = _scan_text_with_policy("\n".join(cur_hunk), scan_pol, include_pii=include_pii)
                if cats:
                    record_py_finding(eff_h_pol["mode"], f"{cur_file}: staged diff hunk contains {', '.join(cats)}")
                cur_hunk.clear()

            for line in diff_proc.stdout.splitlines():
                if line.startswith("diff --git "):
                    flush_py_hunk()
                    in_hunk = False
                elif not in_hunk and line.startswith("+++ "):
                    flush_py_hunk()
                    decoded_hdr = unescape_git_diff_path(line[4:])
                    if decoded_hdr not in staged_set and decoded_hdr.startswith("b/") and decoded_hdr[2:] in staged_set:
                        decoded_hdr = decoded_hdr[2:]
                    cur_file = decoded_hdr
                elif line.startswith("@@ "):
                    flush_py_hunk()
                    in_hunk = True
                elif in_hunk and line.startswith("+"):
                    cur_hunk.append(line[1:])
            flush_py_hunk()

    for df in dry_run_findings:
        sys.stderr.write(f"[dry-run] {df}\n")
    if not blocking_findings:
        return 0
    sys.stderr.write(f"GUARDS.md pre-commit blocked {len(blocking_findings)} violation(s):\n")
    for bf in blocking_findings:
        sys.stderr.write(f"  - {bf}\n")
    return 1


def _cmd_py_convert(args: Sequence[str]) -> int:
    source: Optional[str] = None
    out_path: Optional[Path] = None
    force = False
    dry_run = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--out" and i + 1 < len(args):
            out_path = Path(args[i + 1]).resolve()
            i += 2
        elif a == "--force":
            force = True
            i += 1
        elif a == "--dry-run":
            dry_run = True
            i += 1
        elif not a.startswith("-") and source is None:
            source = a
            i += 1
        else:
            sys.stderr.write(f'Unknown option "{a}" for convert-guardrails\n')
            return 1
    if not source:
        sys.stderr.write("Usage: guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]\n")
        return 1
    src_p = Path(source).resolve()
    converted = convert_guardrails_md(src_p.read_text(encoding="utf-8"))
    parse_guards_policy(converted)
    if dry_run:
        sys.stdout.write(converted)
        return 0
    dest = out_path or (src_p.parent / "GUARDS.md")
    if dest.exists() and not force:
        sys.stderr.write(f"Refusing to overwrite existing {dest} without --force\n")
        return 1
    dest.write_text(converted, encoding="utf-8")
    print(f"Converted {src_p} -> {dest}")
    return 0


def _assert_subset(actual: Any, expected: Any, label: str) -> None:
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            raise AssertionError(f"{label}: expected dict")
        if label.endswith(".actions") and list(actual) != list(expected):
            raise AssertionError(f"{label}: expected names {list(expected)}, got {list(actual)}")
        if label.endswith((".vaultAllowTools", ".actions")) and actual != expected:
            raise AssertionError(f"{label}: expected {expected}, got {actual}")
        for k, v in expected.items():
            if k not in actual:
                raise AssertionError(f"{label}: missing key {k}")
            _assert_subset(actual[k], v, f"{label}.{k}")
    elif actual != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")


def _cmd_py_verify_conformance(args: Sequence[str]) -> int:
    here = Path(__file__).resolve().parent
    default_fixtures = here.parents[1] / "conformance" / "guards-md-v1" / "fixtures.json"
    fixtures_path = default_fixtures
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--fixtures" and i + 1 < len(args):
            fixtures_path = Path(args[i + 1]).resolve()
            i += 2
        else:
            sys.stderr.write(f'Unknown option "{a}" for verify-conformance\n')
            return 1
    text = ""
    if fixtures_path.exists():
        text = fixtures_path.read_text(encoding="utf-8")
    elif fixtures_path == default_fixtures:
        # An installed package carries the shared cases as a module of their own.
        try:
            from guards_md_fixtures import TEXT as text
        except ImportError:
            pass
    if not text:
        sys.stderr.write(f"Fixtures file not found: {fixtures_path}\n")
        return 1
    fixtures = json.loads(text)
    passed = 0
    for c in fixtures["parseValid"]:
        _assert_subset(parse_guards_policy(c["markdown"]), c["expected"], c["id"])
        passed += 1
    for c in fixtures["parseInvalid"]:
        threw = False
        try:
            parse_guards_policy(c["markdown"])
        except GuardsPolicyParseError:
            threw = True
        if not threw:
            raise AssertionError(f"{c['id']}: expected GuardsPolicyParseError")
        passed += 1
    for c in fixtures["mergeMonotonic"]:
        parent = parse_guards_policy(c["parentMarkdown"])
        try:
            merged = merge_guards_policies(parent, c["childMarkdown"], c["childFolder"])
        except GuardsPolicyParseError:
            if not c.get("expectedError"):
                raise
            passed += 1
            continue
        if c.get("expectedError"):
            raise AssertionError(f"{c['id']}: expected a child policy error")
        if "expected" in c:
            _assert_subset(merged, c["expected"], c["id"])
        for cat in c.get("expectedContainsCategories", []):
            if cat not in merged["piiRedaction"].get("categories", []):
                raise AssertionError(f"{c['id']}: missing category {cat}")
        passed += 1
    for c in fixtures["denyPathCases"]:
        if match_deny_path(c["path"], c["patterns"]) != c["denied"]:
            raise AssertionError(f"denyPath {c['path']} mismatch")
        passed += 1
    for c in fixtures.get("streamingVectors", []):
        payload = "".join(c["payloadParts"])
        if redact_one_pass(payload) != c["expected"]:
            raise AssertionError(f"{c['id']} one-pass mismatch")
        if "".join(guard_stream(c["payloadParts"])) != c["expected"]:
            raise AssertionError(f"{c['id']} streaming mismatch")
        passed += 1
    for c in fixtures["convertGuardrailsCases"]:
        conv = convert_guardrails_md(c["sourceMarkdown"])
        parsed = parse_guards_policy(conv)
        if parsed["mode"] != c["expectedMode"] or c["expectedBodyContains"] not in conv:
            raise AssertionError(f"{c['id']} convert mismatch")
        for pattern in c.get("expectedDenyPathsContain", []):
            if pattern not in parsed["piiRedaction"]["denyPaths"]:
                raise AssertionError(f"{c['id']}: missing converted path")
        passed += 1
    print(f"CONFORMANCE PASS: {passed} checks verified against {fixtures_path}")
    return 0


_PY_SELF_PROTECTED_GLOBS: Tuple[str, ...] = (
    "GUARDS.md",
    "**/GUARDS.md",
    "guards.lock",
    "**/guards.lock",
    ".guards/**",
    "**/.guards/**",
    ".git/hooks/**",
    "**/.git/hooks/**",
    ".claude/settings.json",
    "**/.claude/settings.json",
    ".claude/hooks/**",
    "**/.claude/hooks/**",
    ".codex/**",
    "**/.codex/**",
    ".cursor/hooks.json",
    "**/.cursor/hooks.json",
    ".windsurf/hooks.json",
    "**/.windsurf/hooks.json",
    ".clinerules/hooks/**",
    "**/.clinerules/hooks/**",
    ".gemini/settings.json",
    "**/.gemini/settings.json",
    ".agents/hooks.json",
    "**/.agents/hooks.json",
    ".github/hooks/**",
    "**/.github/hooks/**",
    ".opencode/**",
    "**/.opencode/**",
)


def _compile_policy_from_prompt_py(prompt: str, template: Optional[str] = None) -> Dict[str, Any]:
    raw_prompt = (prompt or "").strip()[:4096]
    lower = raw_prompt.lower()
    preset = template if template in (
        "coding-agent", "fintech-pci", "healthcare-clinical", "support-vault", "byog-custom", "air-gapped"
    ) else (
        "healthcare-clinical" if any(w in lower for w in ("hipaa", "fhir", "clinical", "patient", "mrn", "phi"))
        else ("fintech-pci" if any(w in lower for w in ("pci", "card", "iban", "stripe", "bank", "fintech")) else "coding-agent")
    )
    prefixes = sorted({
        m.group(1)
        for m in re.finditer(r"\b([a-z][a-z0-9]{1,23}_(?:live|test|prod|sec|key|tok)_)", raw_prompt, flags=re.I)
    })
    deny_paths = [".env", ".env.*", "*.pem", "*.key", "*id_rsa*", "*id_ed25519*", "*id_ecdsa*"]
    for extra in re.findall(r"(?:\*\*/|\./|[a-zA-Z0-9_.-]+/)[a-zA-Z0-9_.*-]+", raw_prompt):
        if extra not in deny_paths and len(deny_paths) < 24:
            deny_paths.append(extra)
    denylist_yaml = (
        "  denylist:\n" + "\n".join(f'    - "{p}"' for p in prefixes) + "\n"
        if prefixes else ""
    )
    deny_yaml = "\n".join(f'  - "{p}"' for p in deny_paths)
    md = (
        "---\n"
        'guards_spec: "1.0"\n'
        "mode: enforce\n"
        "boundaries:\n"
        "  input: redact\n"
        "  tool_call: block_secrets\n"
        "  tool_output: redact\n"
        "  stream_output: redact\n"
        "  memory_write: redact\n"
        "redaction:\n"
        "  presets: [secrets, pii, financial, clinical]\n"
        f"{denylist_yaml}"
        "deny_paths:\n"
        f"{deny_yaml}\n"
        "---\n\n"
        "# Guardrails for this repository\n\n"
        "- Host code and coding-agent hooks enforce this policy deterministically.\n"
    )
    policy = parse_guards_policy(md)
    return {
        "ok": True,
        "preset": preset,
        "extractedPrefixes": prefixes,
        "markdown": md,
        "policy": policy,
    }


def _load_catalog_py() -> Dict[str, Any]:
    here = Path(__file__).resolve().parent
    for cand in (here / "catalog.json", here.parents[1] / "catalog.json"):
        if cand.is_file():
            try:
                return json.loads(cand.read_text(encoding="utf-8"))
            except Exception:
                pass
    return {
        "catalog_version": "1.7",
        "guards_spec": "1.0",
        "issuer": "Framers Lab, Inc.",
        "catalog_url": "https://www.guards.md/catalog.json",
        "packages": [],
    }


def _iter_mcp_frames(stdin_obj: Any) -> Iterator[Tuple[Any, str]]:
    buf_stream = getattr(stdin_obj, "buffer", None)
    if buf_stream is not None:
        while True:
            raw_line = buf_stream.readline()
            if not raw_line:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue
            if stripped.lower().startswith(b"content-length:"):
                try:
                    n_bytes = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    yield (ValueError("Invalid Content-Length header"), "content-length")
                    continue
                while True:
                    hdr = buf_stream.readline()
                    if not hdr or not hdr.strip():
                        break
                body = buf_stream.read(n_bytes)
                try:
                    yield (json.loads(body.decode("utf-8")), "content-length")
                except Exception as exc:
                    yield (exc, "content-length")
            else:
                try:
                    yield (json.loads(stripped.decode("utf-8")), "line")
                except Exception as exc:
                    yield (exc, "line")
        return

    while True:
        txt_line = stdin_obj.readline()
        if not txt_line:
            break
        t_stripped = txt_line.strip()
        if not t_stripped:
            continue
        if t_stripped.lower().startswith("content-length:"):
            try:
                n_chars = int(t_stripped.split(":", 1)[1].strip())
            except ValueError:
                yield (ValueError("Invalid Content-Length header"), "content-length")
                continue
            while True:
                hdr_t = stdin_obj.readline()
                if not hdr_t or not hdr_t.strip():
                    break
            body_t = stdin_obj.read(n_chars)
            try:
                yield (json.loads(body_t), "content-length")
            except Exception as exc:
                yield (exc, "content-length")
        else:
            try:
                yield (json.loads(t_stripped), "line")
            except Exception as exc:
                yield (exc, "line")


def _cmd_py_mcp_server(args: Sequence[str], server_name: str = "guards-md") -> int:
    lex_dir = Path(os.path.abspath(os.getcwd()))
    target_dir = lex_dir.resolve()
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--dir" and i + 1 < len(args):
            lex_dir = Path(os.path.abspath(args[i + 1]))
            target_dir = lex_dir.resolve()
            i += 2
        elif a in ("--server", "mcp-server"):
            i += 1
        else:
            sys.stderr.write(f'Unknown option "{a}" for mcp-server\n')
            return 1

    tools = [
        {
            "name": "guards_compile_policy",
            "description": "Deterministically compile a plain-English stack and risk description into a monotonic GUARDS.md 1.0 policy.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": {"type": "string"},
                    "template": {"type": "string"},
                },
                "required": ["prompt"],
                "additionalProperties": False,
            },
        },
        {
            "name": "guards_validate",
            "description": "Validate GUARDS.md 1.0 YAML frontmatter or monotonic directory policy inheritance.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "directory": {"type": "string"},
                    "markdown": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "guards_redact",
            "description": "Redact secrets and structured PII from text using the active deterministic GUARDS.md policy.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "markdown": {"type": "string", "description": "Only deny_paths is read. Text settings come from the project."},
                    "chunkSize": {"type": "string", "enum": ["4-char", "16-char", "64-char", "full"]},
                },
                "required": ["text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "guards_check_path",
            "description": "Check whether a file path is permitted or blocked by GUARDS.md deny_paths and self-protection rules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "markdown": {"type": "string", "description": "Adds only deny_paths for this call."},
                    "write": {"type": "boolean"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "guards_catalog",
            "description": "Return the open-source GUARDS.md 1.0 package and complementary tool catalog JSON.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
    ]

    def send_reply(payload: Dict[str, Any], framing: str = "line") -> None:
        encoded_str = json.dumps(payload, separators=(",", ":"))
        out_buf = getattr(sys.stdout, "buffer", None)
        if framing == "content-length":
            raw_b = encoded_str.encode("utf-8")
            if out_buf is not None:
                out_buf.write(f"Content-Length: {len(raw_b)}\r\n\r\n".encode("ascii") + raw_b)
                out_buf.flush()
            else:
                sys.stdout.write(f"Content-Length: {len(raw_b)}\r\n\r\n" + encoded_str)
                sys.stdout.flush()
        else:
            sys.stdout.write(encoded_str + "\n")
            sys.stdout.flush()

    real_root = Path(os.path.realpath(str(target_dir)))

    for msg, framing in _iter_mcp_frames(sys.stdin):
        if isinstance(msg, Exception):
            send_reply({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(msg)}}, framing)
            continue
        if not isinstance(msg, dict):
            continue
        has_id = "id" in msg and msg["id"] is not None
        msg_id = msg.get("id")
        method = str(msg.get("method") or "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if method == "initialize":
            req_ver = params.get("protocolVersion") if isinstance(params.get("protocolVersion"), str) else "2024-11-05"
            if has_id:
                send_reply({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": req_ver or "2024-11-05",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": server_name, "version": "1.6.2"},
                    },
                }, framing)
            continue
        if method.startswith("notifications/"):
            continue
        if method == "ping":
            if has_id:
                send_reply({"jsonrpc": "2.0", "id": msg_id, "result": {}}, framing)
            continue
        if method == "tools/list":
            if has_id:
                send_reply({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools}}, framing)
            continue
        if method in ("resources/list", "prompts/list"):
            key = "resources" if method == "resources/list" else "prompts"
            if has_id:
                send_reply({"jsonrpc": "2.0", "id": msg_id, "result": {key: []}}, framing)
            continue
        if method == "tools/call":
            if not has_id:
                continue
            t_name = str(params.get("name") or "")
            t_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            try:
                if t_name in ("guards_compile_policy", "guards_compile"):
                    compiled = _compile_policy_from_prompt_py(
                        str(t_args.get("prompt") or ""),
                        t_args.get("template") if isinstance(t_args.get("template"), str) else None,
                    )
                    send_reply({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"isError": False, "content": [{"type": "text", "text": json.dumps(compiled)}], "structuredContent": compiled},
                    }, framing)
                    continue

                if t_name in ("guards_catalog", "guards_list_catalog"):
                    cat_obj = _load_catalog_py()
                    send_reply({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"isError": False, "content": [{"type": "text", "text": json.dumps(cat_obj)}], "structuredContent": cat_obj},
                    }, framing)
                    continue

                if t_name in ("guards_validate", "guards_validate_policy"):
                    if isinstance(t_args.get("markdown"), str):
                        try:
                            pol = parse_guards_policy(t_args["markdown"])
                            out: Dict[str, Any] = {"ok": True, "valid": True, "policy": pol}
                            is_err = False
                        except Exception as exc:
                            out = {"ok": False, "valid": False, "error": str(exc)}
                            is_err = True
                    else:
                        sub = (target_dir / t_args["directory"]).resolve() if isinstance(t_args.get("directory"), str) and t_args["directory"] else target_dir
                        tree = _validate_policy_tree(sub)
                        out = {"ok": tree["ok"], "valid": tree["ok"], **tree}
                        is_err = not tree["ok"]
                    send_reply({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"isError": is_err, "content": [{"type": "text", "text": json.dumps(out)}], "structuredContent": out},
                    }, framing)
                    continue

                if t_name in ("guards_redact", "guards_redact_sample"):
                    text = str(t_args.get("text") or "")
                    repo_pol = load_policy_for_dir(target_dir, root=target_dir)
                    base_pol = {**repo_pol, "allowSubdirRelax": False}
                    md_arg = t_args.get("markdown")
                    pol = _merge_request_policy(base_pol, md_arg) if isinstance(md_arg, str) and md_arg.strip() else base_pol
                    chunk_mode = t_args.get("chunkSize") if t_args.get("chunkSize") in ("4-char", "16-char", "64-char", "full") else "full"
                    if chunk_mode != "full":
                        step = 4 if chunk_mode == "4-char" else (64 if chunk_mode == "64-char" else 16)
                        pieces = [text[j : j + step] for j in range(0, len(text), step)]
                        redacted = "".join(guard_stream(pieces, policy=pol))
                    else:
                        redacted = redact_one_pass(text, policy=pol)
                    out = {"redactedText": redacted, "chunkMode": chunk_mode}
                    send_reply({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"isError": False, "content": [{"type": "text", "text": json.dumps(out)}], "structuredContent": out},
                    }, framing)
                    continue

                if t_name == "guards_check_path":
                    raw_path = str(t_args.get("path") or "")
                    is_write = bool(t_args.get("write"))
                    repo_pol = load_policy_for_dir(target_dir, root=target_dir)
                    eff_pol: Dict[str, Any] = {**repo_pol, "allowSubdirRelax": False}

                    slashed = raw_path.replace("\\", "/")
                    cand_p = Path(slashed)
                    raw_join = str(cand_p) if cand_p.is_absolute() else os.path.join(str(lex_dir), slashed)
                    abs_lexical = Path(os.path.abspath(raw_join))
                    real_target = Path(os.path.realpath(raw_join))

                    candidates: List[str] = [slashed, abs_lexical.as_posix(), real_target.as_posix()]
                    try:
                        lex_rel = abs_lexical.relative_to(lex_dir).as_posix()
                        if lex_rel not in (".", ""):
                            candidates.append(lex_rel)
                    except ValueError:
                        pass

                    escaped_via_symlink = False
                    try:
                        real_rel = real_target.relative_to(real_root).as_posix()
                        if real_rel not in (".", ""):
                            candidates.append(real_rel)
                    except ValueError:
                        if not cand_p.is_absolute() and (os.path.lexists(raw_join) or os.path.lexists(str(abs_lexical))):
                            escaped_via_symlink = True

                    # A root-anchored rule starts at the project, even when the
                    # absolute path to the project shares its first component.
                    policy_paths = []
                    for probe_target, probe_root in ((abs_lexical, lex_dir), (real_target, real_root)):
                        try:
                            relative = probe_target.relative_to(probe_root)
                        except ValueError:
                            policy_paths.append(probe_target.as_posix())
                            continue
                        policy_paths.append(relative.as_posix())
                        sub_pol = _collect_effective_policy_for_rel(probe_root, relative.as_posix())
                        paths = eff_pol["piiRedaction"]
                        paths["denyPaths"] = _unique_paths(paths["denyPaths"] + sub_pol["piiRedaction"]["denyPaths"])

                    md_arg = t_args.get("markdown")
                    pol = _merge_request_policy(eff_pol, md_arg) if isinstance(md_arg, str) and md_arg.strip() else eff_pol

                    self_blocked = is_write and any(match_deny_path(c, _PY_SELF_PROTECTED_GLOBS) for c in candidates)
                    deny_blocked = escaped_via_symlink or any(
                        match_deny_path(c, pol["piiRedaction"]["denyPaths"]) for c in policy_paths
                    )
                    denied = self_blocked or deny_blocked
                    reason = "GUARDS_SELF_PROTECTED_PATH" if self_blocked else ("GUARDS_DENY_PATH" if deny_blocked else None)
                    out = {"allowed": not denied, "denied": denied, "path": raw_path, "reason": reason}
                    send_reply({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"isError": False, "content": [{"type": "text", "text": json.dumps(out)}], "structuredContent": out},
                    }, framing)
                    continue

                send_reply({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": f'Unknown tool "{t_name}"'}}, framing)
            except Exception as exc:
                send_reply({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
                }, framing)
            continue
        if has_id:
            send_reply({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}, framing)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Command-line entrypoint for Python `guards-md`, `guardrails-md`, `mcp-guards`, and aliases."""
    args = list(sys.argv[1:] if argv is None else argv)
    bin_base = Path(sys.argv[0]).stem.lower() if argv is None and sys.argv else "guards-md"

    if bin_base.startswith("create-"):
        if args and args[0] in ("-h", "--help"):
            print(f"{bin_base} v1.6.2 (GUARDS.md 1.0 Python project initializer)\n\nUsage:\n  {bin_base} [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]")
            return 0
        if args and args[0] in ("-v", "--version"):
            print("1.6.2")
            return 0
        forward = args[1:] if args and args[0] == "init" else args
        return _cmd_py_init(forward)

    if "mcp" in bin_base:
        if args and args[0] in ("-v", "--version"):
            print("1.6.2")
            return 0
        if (args and args[0] in ("-h", "--help")) or (not args and sys.stdin.isatty()):
            print(f"{bin_base} v1.6.2 (GUARDS.md 1.0 Python stdio MCP server)\n\nUsage:\n  {bin_base} [--server] [--dir <path>]")
            return 0
        return _cmd_py_mcp_server(args, server_name=bin_base)

    if not args or args[0] in ("-h", "--help"):
        print(
            "guards-md v1.6.2 (Python standard-library CLI)\n\n"
            "Usage:\n"
            "  guards-md init [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]\n"
            "  guards-md check [dir] [--json]\n"
            "  guards-md pipe [--dir <path>]\n"
            "  guards-md pre-commit [--dir <path>] [--include-pii] [--files <paths...>]\n"
            "  guards-md mcp-server [--dir <path>]\n"
            "  guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]\n"
            "  guards-md verify-conformance [--fixtures <path>]"
        )
        return 0
    cmd, rest = args[0], args[1:]
    if cmd in ("-v", "--version"):
        print("1.6.2")
        return 0
    if cmd == "init":
        return _cmd_py_init(rest)
    if cmd == "check":
        return _cmd_py_check(rest)
    if cmd in ("pipe", "stream-redact"):
        return _cmd_py_pipe(rest)
    if cmd == "pre-commit":
        try:
            return _cmd_py_pre_commit(rest)
        except (GuardsPolicyParseError, OSError, UnicodeError) as exc:
            sys.stderr.write(f"guards-md pre-commit: {exc}\n")
            return 2
    if cmd in ("mcp-server", "--server"):
        return _cmd_py_mcp_server(rest)
    if cmd == "convert-guardrails":
        return _cmd_py_convert(rest)
    if cmd == "verify-conformance":
        return _cmd_py_verify_conformance(rest)
    sys.stderr.write(f'Unknown subcommand "{cmd}"\n')
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
