"""
guards_md.py: Zero-dependency Python 3.9+ reference implementation of the
GUARDS.md 1.0 open file format, monotonic directory policy inheritance,
deny_paths glob matching, GUARDRAILS.md converter, and bounded-lookahead
streaming PII/secret redaction across all 36 built-in Tier-0 detectors.

Uses Python standard library modules only.
"""

from __future__ import annotations

import copy
import io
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
    Set,
    Tuple,
    Union,
)

__all__ = [
    "AGENTS_MD_FENCE_END",
    "AGENTS_MD_FENCE_START",
    "AGENTS_MD_LINK_BLOCK",
    "ALL_PII_CATEGORIES",
    "BUILTIN_ACTION_NAMES",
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

BUILTIN_ACTION_NAMES: Tuple[str, ...] = (
    "send_email",
    "send_message",
    "post_public",
    "deploy",
    "publish_package",
    "spend_money",
    "delete_data",
)
_BUILTIN_ACTION_SET = frozenset(BUILTIN_ACTION_NAMES)
_VALID_ACTION_DECISIONS = frozenset(("ask", "deny"))
_VALID_ACTION_RULE_KEYS = frozenset(("decision", "tools", "commands", "review"))
_ACTION_DECISION_RANK: Dict[str, int] = {"ask": 1, "deny": 2}

VALID_PRESETS = frozenset(("pii", "financial", "clinical", "secrets"))
VALID_STYLES = frozenset(("placeholder", "indexed-placeholder", "mask", "hash", "category-tag"))
FORBIDDEN_KEYS = frozenset(("__proto__", "prototype", "constructor"))
_VALID_TOP_KEYS = frozenset(
    (
        "$schema",
        "guards_spec",
        "issuer",
        "standard",
        "license",
        "mode",
        "preset",
        "allow_subdir_relax",
        "boundaries",
        "pii_redaction",
        "premise_guard",
        "actions",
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
    "verify_and_redact": 3,
    "block": 4,
}


class GuardsPolicyParseError(ValueError):
    """Raised when GUARDS.md frontmatter is malformed, duplicated, or unsupported."""

    def __init__(self, message: str, line: Optional[int] = None) -> None:
        self.line = line
        prefix = f"GUARDS.md line {line}: " if line is not None else "GUARDS.md: "
        super().__init__(f"{prefix}{message}")


def create_default_guards_policy() -> Dict[str, Any]:
    """Return the default strict GUARDS.md 1.0 policy (enforce mode, deny-all vault)."""
    return {
        "guardsSpec": "1.0",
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
            "memoryWrite": "verify_and_redact",
        },
        "piiRedaction": {
            "enabled": True,
            "presets": ["pii", "financial", "clinical", "secrets"],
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
        "actions": {},
    }


def _strip_inline_comment(raw: str) -> str:
    in_single = False
    in_double = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if in_double and ch == "\\" and i + 1 < len(raw):
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (i == 0 or raw[i - 1].isspace()):
            return raw[:i].strip()
        i += 1
    return raw.strip()


def _unquote_string(val: str, line_num: int) -> str:
    if val.startswith('"'):
        if not val.endswith('"') or len(val) < 2:
            raise GuardsPolicyParseError("Unterminated double-quoted string", line_num)
        return val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if val.startswith("'"):
        if not val.endswith("'") or len(val) < 2:
            raise GuardsPolicyParseError("Unterminated single-quoted string", line_num)
        return val[1:-1].replace("''", "'")
    return val


_NON_STRING_PATTERN = re.compile(
    r"""^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?|0x[0-9a-f]+|0o[0-7]+|[-+]?\.inf|\.nan)$|^[\[{]|^[^"'].*:(?:[ \t]|$)""",
    re.IGNORECASE,
)


def _parse_list_string(raw: str, line_num: int, key: str) -> str:
    if key == "deny_paths" and (not raw or _NON_STRING_PATTERN.match(raw)):
        raise GuardsPolicyParseError("Each deny_paths entry must be a string", line_num)
    return _unquote_string(raw, line_num)


def _parse_scalar(raw: str, line_num: int, key: str = "") -> Any:
    cleaned = _strip_inline_comment(raw)
    if cleaned.startswith("[") and cleaned.endswith("]"):
        inner = cleaned[1:-1].strip()
        if not inner:
            return []
        items: List[str] = []
        current: List[str] = []
        in_single = False
        in_double = False
        i = 0
        while i < len(inner):
            ch = inner[i]
            if in_double and ch == "\\" and i + 1 < len(inner):
                current.append(ch)
                current.append(inner[i + 1])
                i += 2
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                current.append(ch)
            elif ch == '"' and not in_single:
                in_double = not in_double
                current.append(ch)
            elif ch == "," and not in_single and not in_double:
                items.append(_parse_list_string("".join(current).strip(), line_num, key))
                current = []
            else:
                current.append(ch)
            i += 1
        if in_single or in_double:
            raise GuardsPolicyParseError("Unterminated quote inside inline array", line_num)
        tail = "".join(current).strip()
        if tail:
            items.append(_parse_list_string(tail, line_num, key))
        return items
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    if re.fullmatch(r"-?\d+(?:\.\d+)?", cleaned):
        return float(cleaned) if "." in cleaned else int(cleaned)
    return _unquote_string(cleaned, line_num)


def _expect_bool(val: Any, key: str, line_num: int) -> bool:
    if not isinstance(val, bool):
        raise GuardsPolicyParseError(f"Expected boolean for {key}", line_num)
    return val


def _expect_pos_int(val: Any, key: str, line_num: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise GuardsPolicyParseError(f"Expected positive integer for {key}", line_num)
    return val


def _expect_str_list(val: Any, key: str, line_num: int) -> List[str]:
    if not isinstance(val, list) or any(not isinstance(item, str) for item in val):
        raise GuardsPolicyParseError(f"Expected string array for {key}", line_num)
    return list(val)


def parse_guards_policy(markdown: str) -> Dict[str, Any]:
    """Parse GUARDS.md YAML frontmatter strictly according to GUARDS.md 1.0."""
    lines = markdown.replace("\r\n", "\n").split("\n")
    if not lines or lines[0].strip() != "---":
        raise GuardsPolicyParseError('Missing opening YAML frontmatter delimiter "---"', 1)

    end_idx = -1
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx == -1:
        raise GuardsPolicyParseError('Missing closing YAML frontmatter delimiter "---"')

    root: Dict[str, Any] = {}
    seen_paths = set()
    current_section: Optional[str] = None
    current_submap: Optional[str] = None
    current_list_target: Optional[Tuple[Dict[str, Any], str]] = None

    for i in range(1, end_idx):
        line_num = i + 1
        raw_line = lines[i]
        trimmed = raw_line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if raw_line[indent:].startswith("\t") or indent % 2 != 0:
            raise GuardsPolicyParseError("Indentation must use multiples of 2 spaces", line_num)

        if trimmed.startswith("- "):
            if current_list_target is None:
                raise GuardsPolicyParseError("Unexpected list item without a parent key", line_num)
            if current_section == "actions" and indent not in (4, 6):
                raise GuardsPolicyParseError("Action list items must use 4 or 6 spaces", line_num)
            parent_map, target_key = current_list_target
            arr = parent_map.get(target_key)
            if not isinstance(arr, list):
                raise GuardsPolicyParseError(f'Cannot append list item to non-array "{target_key}"', line_num)
            if current_submap is None and target_key == "deny_paths":
                item_val = _parse_list_string(_strip_inline_comment(trimmed[2:]), line_num, target_key)
            else:
                item_val = _parse_scalar(trimmed[2:], line_num)
            if not isinstance(item_val, str):
                raise GuardsPolicyParseError("Block list items must be strings", line_num)
            arr.append(item_val)
            continue

        current_list_target = None
        colon_idx = trimmed.find(":")
        if colon_idx <= 0:
            raise GuardsPolicyParseError(f'Malformed key-value line "{trimmed}"', line_num)

        key = _unquote_string(trimmed[:colon_idx].strip(), line_num)
        if key in FORBIDDEN_KEYS:
            raise GuardsPolicyParseError(f'Forbidden key "{key}"', line_num)
        rest = _strip_inline_comment(trimmed[colon_idx + 1 :])

        if indent == 0:
            current_section = None
            current_submap = None
            if key in seen_paths:
                raise GuardsPolicyParseError(f'Duplicate key "{key}"', line_num)
            seen_paths.add(key)
            if not rest:
                root[key] = {}
                current_section = key
            elif rest == "{}":
                root[key] = {}
            else:
                root[key] = _unquote_string(rest, line_num) if key == "guards_spec" else _parse_scalar(rest, line_num)
        elif indent == 2:
            if current_section is None:
                raise GuardsPolicyParseError(f'Indented key "{key}" has no parent section', line_num)
            current_submap = None
            parent_obj = root[current_section]
            path_key = f"{current_section}.{key}"
            if path_key in seen_paths:
                raise GuardsPolicyParseError(f'Duplicate key "{path_key}"', line_num)
            seen_paths.add(path_key)
            if not rest:
                if key == "vault_allow_tools" or current_section == "actions":
                    parent_obj[key] = {}
                    current_submap = key
                else:
                    parent_obj[key] = []
                    current_list_target = (parent_obj, key)
            elif rest == "{}":
                parent_obj[key] = {}
            else:
                parent_obj[key] = _parse_scalar(rest, line_num, key)
        elif indent == 4:
            if current_section is None or current_submap is None:
                raise GuardsPolicyParseError(f'Deeply indented key "{key}" has no nested map parent', line_num)
            sub_obj = root[current_section][current_submap]
            tool_key = _unquote_string(key, line_num)
            if tool_key in FORBIDDEN_KEYS:
                raise GuardsPolicyParseError(f'Forbidden tool key "{tool_key}"', line_num)
            path_key = f"{current_section}.{current_submap}.{tool_key}"
            if path_key in seen_paths:
                raise GuardsPolicyParseError(f'Duplicate key "{path_key}"', line_num)
            seen_paths.add(path_key)
            if not rest:
                sub_obj[tool_key] = []
                current_list_target = (sub_obj, tool_key)
            else:
                sub_obj[tool_key] = _parse_scalar(rest, line_num)
        else:
            raise GuardsPolicyParseError("Maximum nesting depth (4 spaces) exceeded", line_num)

    for top_key in root:
        if top_key not in _VALID_TOP_KEYS:
            raise GuardsPolicyParseError(f'Unknown top-level key "{top_key}"')

    if "$schema" in root:
        if not isinstance(root["$schema"], str) or not root["$schema"].strip():
            raise GuardsPolicyParseError("Expected non-empty string for $schema")

    policy = create_default_guards_policy()

    if "guards_spec" not in root:
        raise GuardsPolicyParseError('Missing required guards_spec: "1.0"')
    if str(root["guards_spec"]) != "1.0":
        raise GuardsPolicyParseError(
            f'Unsupported guards_spec version "{root["guards_spec"]}" (expected "1.0")'
        )
    if isinstance(root.get("issuer"), str) and root["issuer"].strip():
        policy["issuer"] = root["issuer"].strip()
    if isinstance(root.get("standard"), str) and root["standard"].strip():
        policy["standard"] = root["standard"].strip()
    if isinstance(root.get("license"), str) and root["license"].strip():
        policy["license"] = root["license"].strip()
    if "mode" in root:
        if root["mode"] not in ("enforce", "dry-run"):
            raise GuardsPolicyParseError(f'Invalid mode "{root["mode"]}"')
        policy["mode"] = root["mode"]
    if "preset" in root:
        if root["preset"] not in ("coding-agent", "support-vault", "clinical-building-block", "custom"):
            raise GuardsPolicyParseError(f'Invalid preset "{root["preset"]}"')
        policy["preset"] = root["preset"]
    if "allow_subdir_relax" in root:
        policy["allowSubdirRelax"] = _expect_bool(root["allow_subdir_relax"], "allow_subdir_relax", 1)

    if "boundaries" in root:
        boundaries = root["boundaries"]
        if not isinstance(boundaries, dict):
            raise GuardsPolicyParseError("boundaries must be a mapping")
        for b_key in boundaries:
            if b_key not in _VALID_BOUNDARY_KEYS:
                raise GuardsPolicyParseError(f'Unknown boundaries key "{b_key}"')
        for field, target, rank_map in (
            ("input", "input", TEXT_BOUNDARY_RANK),
            ("tool_call", "toolCall", TOOL_CALL_BOUNDARY_RANK),
            ("tool_output", "toolOutput", TEXT_BOUNDARY_RANK),
            ("stream_output", "streamOutput", TEXT_BOUNDARY_RANK),
            ("memory_write", "memoryWrite", MEMORY_WRITE_BOUNDARY_RANK),
        ):
            if field in boundaries:
                val = boundaries[field]
                if not isinstance(val, str) or val not in rank_map:
                    raise GuardsPolicyParseError(f'Invalid boundaries.{field} action "{val}"')
                policy["boundaries"][target] = val

    if "pii_redaction" in root:
        pii = root["pii_redaction"]
        if not isinstance(pii, dict):
            raise GuardsPolicyParseError("pii_redaction must be a mapping")
        for p_key in pii:
            if p_key not in _VALID_PII_KEYS:
                raise GuardsPolicyParseError(f'Unknown pii_redaction key "{p_key}"')
        pr = policy["piiRedaction"]
        if "enabled" in pii:
            pr["enabled"] = _expect_bool(pii["enabled"], "pii_redaction.enabled", 1)
        if "presets" in pii:
            items = _expect_str_list(pii["presets"], "pii_redaction.presets", 1)
            for item in items:
                if item not in VALID_PRESETS:
                    raise GuardsPolicyParseError(f'Unknown PII preset "{item}"')
            pr["presets"] = items
        if "categories" in pii:
            items = _expect_str_list(pii["categories"], "pii_redaction.categories", 1)
            for item in items:
                if item not in ALL_PII_CATEGORIES:
                    raise GuardsPolicyParseError(f'Unknown PII category "{item}"')
            pr["categories"] = items
        if "style" in pii:
            if not isinstance(pii["style"], str) or pii["style"] not in VALID_STYLES:
                raise GuardsPolicyParseError(f'Unknown redaction style "{pii["style"]}"')
            pr["style"] = pii["style"]
        if "code_diff_immunity" in pii:
            pr["codeDiffImmunity"] = _expect_bool(pii["code_diff_immunity"], "pii_redaction.code_diff_immunity", 1)
        if "holdback_chars" in pii:
            hb = _expect_pos_int(pii["holdback_chars"], "pii_redaction.holdback_chars", 1)
            if hb < 64 or hb > 1024:
                raise GuardsPolicyParseError("pii_redaction.holdback_chars must be in [64, 1024]")
            pr["holdbackChars"] = hb
        if "max_token_chars" in pii:
            mt = _expect_pos_int(pii["max_token_chars"], "pii_redaction.max_token_chars", 1)
            if mt < 64 or mt > 16384:
                raise GuardsPolicyParseError("pii_redaction.max_token_chars must be in [64, 16384]")
            pr["maxTokenChars"] = mt
        if "max_block_chars" in pii:
            mb = _expect_pos_int(pii["max_block_chars"], "pii_redaction.max_block_chars", 1)
            if mb < 256 or mb > 65536:
                raise GuardsPolicyParseError("pii_redaction.max_block_chars must be in [256, 65536]")
            pr["maxBlockChars"] = mb
        if "vault_enabled" in pii:
            pr["vaultEnabled"] = _expect_bool(pii["vault_enabled"], "pii_redaction.vault_enabled", 1)
        if "vault_allow_tools" in pii:
            vat = pii["vault_allow_tools"]
            if isinstance(vat, list):
                if len(vat) > 0:
                    raise GuardsPolicyParseError(
                        "pii_redaction.vault_allow_tools must map tool names to explicit argument-key arrays"
                    )
                pr["vaultAllowTools"] = {}
            elif isinstance(vat, dict):
                allow_map: Dict[str, List[str]] = {}
                for tool_name, keys_val in vat.items():
                    allow_map[tool_name] = _expect_str_list(
                        keys_val, f"pii_redaction.vault_allow_tools.{tool_name}", 1
                    )
                pr["vaultAllowTools"] = allow_map
            else:
                raise GuardsPolicyParseError("Invalid pii_redaction.vault_allow_tools map")
        if "deny_paths" in pii:
            patterns = _expect_str_list(pii["deny_paths"], "pii_redaction.deny_paths", 1)
            pr["denyPaths"] = [_normalize_deny_pattern(pattern) for pattern in patterns]
        if "allowlist" in pii:
            pr["allowlist"] = _expect_str_list(pii["allowlist"], "pii_redaction.allowlist", 1)
        if "denylist" in pii:
            dl = _expect_str_list(pii["denylist"], "pii_redaction.denylist", 1)
            for term in dl:
                if len(term) > pr["maxTokenChars"]:
                    raise GuardsPolicyParseError(
                        f"pii_redaction.denylist literal length ({len(term)}) exceeds max_token_chars ({pr['maxTokenChars']})"
                    )
            pr["denylist"] = dl

    if "premise_guard" in root:
        pg = root["premise_guard"]
        if not isinstance(pg, dict):
            raise GuardsPolicyParseError("premise_guard must be a mapping")
        for pg_key in pg:
            if pg_key not in _VALID_PREMISE_KEYS:
                raise GuardsPolicyParseError(f'Unknown premise_guard key "{pg_key}"')
        pout = policy["premiseGuard"]
        if "enabled" in pg:
            pout["enabled"] = _expect_bool(pg["enabled"], "premise_guard.enabled", 1)
        if "cue_gate" in pg:
            pout["cueGate"] = _expect_bool(pg["cue_gate"], "premise_guard.cue_gate", 1)
        if "min_confidence" in pg:
            mc = pg["min_confidence"]
            if isinstance(mc, bool) or not isinstance(mc, (int, float)) or mc < 0 or mc > 1:
                raise GuardsPolicyParseError("premise_guard.min_confidence must be in [0, 1]")
            pout["minConfidence"] = float(mc)
        if "revisions" in pg:
            if pg["revisions"] not in ("allow", "deny"):
                raise GuardsPolicyParseError(f'Invalid premise_guard.revisions "{pg["revisions"]}"')
            pout["revisions"] = pg["revisions"]
        if "fail_open" in pg:
            pout["failOpen"] = _expect_bool(pg["fail_open"], "premise_guard.fail_open", 1)

    if "actions" in root:
        raw_actions = root["actions"]
        if not isinstance(raw_actions, dict):
            raise GuardsPolicyParseError("actions must be a mapping")
        norm_actions: Dict[str, Any] = {}
        for act_name, raw_rule in raw_actions.items():
            if not act_name or act_name in FORBIDDEN_KEYS:
                raise GuardsPolicyParseError(f'Forbidden or empty action key "{act_name}"')
            if isinstance(raw_rule, str):
                if raw_rule not in _VALID_ACTION_DECISIONS:
                    raise GuardsPolicyParseError(
                        f'Invalid action decision "{raw_rule}" for actions.{act_name} (expected "ask" or "deny")'
                    )
                if act_name not in _BUILTIN_ACTION_SET:
                    raise GuardsPolicyParseError(
                        f'Unknown built-in action "{act_name}"; custom actions must specify {{ decision, tools }} or {{ decision, commands }}'
                    )
                norm_actions[act_name] = raw_rule
            elif isinstance(raw_rule, dict):
                for rk in raw_rule:
                    if rk in FORBIDDEN_KEYS:
                        raise GuardsPolicyParseError(f'Forbidden key "{rk}" in actions.{act_name}')
                    if rk not in _VALID_ACTION_RULE_KEYS:
                        raise GuardsPolicyParseError(f'Unknown key "{rk}" in actions.{act_name}')
                dec = raw_rule.get("decision")
                if not isinstance(dec, str) or dec not in _VALID_ACTION_DECISIONS:
                    raise GuardsPolicyParseError(
                        f'Invalid decision "{dec}" in actions.{act_name} (expected "ask" or "deny")'
                    )
                tools_l = (
                    _expect_str_list(raw_rule["tools"], f"actions.{act_name}.tools", 1)
                    if "tools" in raw_rule
                    else []
                )
                cmds_l = (
                    _expect_str_list(raw_rule["commands"], f"actions.{act_name}.commands", 1)
                    if "commands" in raw_rule
                    else []
                )
                rev_l = (
                    _expect_str_list(raw_rule["review"], f"actions.{act_name}.review", 1)
                    if "review" in raw_rule
                    else []
                )
                if any(not s.strip() for s in tools_l + cmds_l + rev_l):
                    raise GuardsPolicyParseError(f"actions.{act_name} pattern entries must be non-empty strings")
                if act_name not in _BUILTIN_ACTION_SET and not tools_l and not cmds_l:
                    raise GuardsPolicyParseError(
                        f'Custom action "{act_name}" must specify at least one pattern in tools or commands'
                    )
                if act_name in _BUILTIN_ACTION_SET and not tools_l and not cmds_l and not rev_l:
                    norm_actions[act_name] = dec
                else:
                    norm_actions[act_name] = {
                        "decision": dec,
                        "tools": tools_l,
                        "commands": cmds_l,
                        "review": rev_l,
                    }
            else:
                raise GuardsPolicyParseError(f"Invalid rule for actions.{act_name}")
        policy["actions"] = norm_actions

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


def merge_guards_policies(parent: Dict[str, Any], child: Dict[str, Any]) -> Dict[str, Any]:
    """Merge parent and subdirectory policies with strict monotonic tightening."""
    allow_relax = bool(parent.get("allowSubdirRelax") and child.get("allowSubdirRelax"))
    if parent.get("allowSubdirRelax"):
        merged = copy.deepcopy(child)
        merged["allowSubdirRelax"] = allow_relax
        return merged

    pb = parent["boundaries"]
    cb = child["boundaries"]
    pp = parent["piiRedaction"]
    cp = child["piiRedaction"]
    pg_p = parent["premiseGuard"]
    pg_c = child["premiseGuard"]

    def stricter(a: str, b: str, rank: Dict[str, int]) -> str:
        return a if rank[a] >= rank[b] else b

    def stricter_tool_call(a: str, b: str) -> str:
        if (a == "block_secrets" and b == "redact") or (a == "redact" and b == "block_secrets"):
            return "block"
        return stricter(a, b, TOOL_CALL_BOUNDARY_RANK)

    parent_allow_set = set(pp.get("allowlist", []))
    merged_allowlist = [x for x in cp.get("allowlist", []) if x in parent_allow_set]

    vault_allow: Dict[str, List[str]] = {}
    p_vat = pp.get("vaultAllowTools", {})
    c_vat = cp.get("vaultAllowTools", {})
    for tool_name, p_keys in p_vat.items():
        if tool_name not in c_vat:
            continue
        c_set = set(c_vat[tool_name])
        inter = [k for k in p_keys if k in c_set]
        if inter:
            vault_allow[tool_name] = inter

    merged_pii: Dict[str, Any] = {
        "enabled": bool(pp["enabled"] or cp["enabled"]),
        "presets": _union_preserve(pp["presets"], cp["presets"]),
        "style": pp["style"],
        "codeDiffImmunity": bool(pp["codeDiffImmunity"] and cp["codeDiffImmunity"]),
        "holdbackChars": max(pp["holdbackChars"], cp["holdbackChars"]),
        "maxTokenChars": max(pp["maxTokenChars"], cp["maxTokenChars"]),
        "maxBlockChars": max(pp["maxBlockChars"], cp["maxBlockChars"]),
        "vaultEnabled": bool(pp["vaultEnabled"] and cp["vaultEnabled"]),
        "vaultAllowTools": vault_allow,
        "denyPaths": _union_preserve(pp["denyPaths"], cp["denyPaths"]),
        "allowlist": merged_allowlist,
        "denylist": _union_preserve(pp["denylist"], cp["denylist"]),
    }
    if "categories" in pp or "categories" in cp:
        merged_pii["categories"] = _union_preserve(_expand_categories(pp), _expand_categories(cp))

    return {
        "guardsSpec": "1.0",
        "issuer": parent["issuer"],
        "standard": parent["standard"],
        "license": parent["license"],
        "mode": "enforce" if (parent["mode"] == "enforce" or child["mode"] == "enforce") else "dry-run",
        "preset": "custom" if child["preset"] == "custom" else parent["preset"],
        "allowSubdirRelax": False,
        "boundaries": {
            "input": stricter(pb["input"], cb["input"], TEXT_BOUNDARY_RANK),
            "toolCall": stricter_tool_call(pb["toolCall"], cb["toolCall"]),
            "toolOutput": stricter(pb["toolOutput"], cb["toolOutput"], TEXT_BOUNDARY_RANK),
            "streamOutput": stricter(pb["streamOutput"], cb["streamOutput"], TEXT_BOUNDARY_RANK),
            "memoryWrite": stricter(pb["memoryWrite"], cb["memoryWrite"], MEMORY_WRITE_BOUNDARY_RANK),
        },
        "piiRedaction": merged_pii,
        "premiseGuard": {
            "enabled": bool(pg_p["enabled"] or pg_c["enabled"]),
            "cueGate": bool(pg_p["cueGate"] and pg_c["cueGate"]),
            "minConfidence": min(pg_p["minConfidence"], pg_c["minConfidence"]),
            "revisions": "deny" if (pg_p["revisions"] == "deny" or pg_c["revisions"] == "deny") else "allow",
            "failOpen": bool(pg_p["failOpen"] and pg_c["failOpen"]),
        },
        "actions": _merge_action_maps_py(parent.get("actions", {}), child.get("actions", {})),
    }


def _merge_action_maps_py(parent_actions: Dict[str, Any], child_actions: Dict[str, Any]) -> Dict[str, Any]:
    keys = _union_preserve(list((parent_actions or {}).keys()), list((child_actions or {}).keys()))
    out: Dict[str, Any] = {}
    for k in keys:
        if k in FORBIDDEN_KEYS:
            continue
        has_p = k in (parent_actions or {})
        has_c = k in (child_actions or {})
        if has_p and not has_c:
            out[k] = copy.deepcopy(parent_actions[k])
            continue
        if has_c and not has_p:
            out[k] = copy.deepcopy(child_actions[k])
            continue
        p_raw = parent_actions[k]
        c_raw = child_actions[k]
        p_obj = {"decision": p_raw, "tools": [], "commands": [], "review": []} if isinstance(p_raw, str) else p_raw
        c_obj = {"decision": c_raw, "tools": [], "commands": [], "review": []} if isinstance(c_raw, str) else c_raw
        dec = (
            p_obj["decision"]
            if _ACTION_DECISION_RANK.get(p_obj["decision"], 0) >= _ACTION_DECISION_RANK.get(c_obj["decision"], 0)
            else c_obj["decision"]
        )
        tools_u = _union_preserve(p_obj.get("tools", []), c_obj.get("tools", []))
        cmds_u = _union_preserve(p_obj.get("commands", []), c_obj.get("commands", []))
        rev_u = _union_preserve(p_obj.get("review", []), c_obj.get("review", []))
        if k in _BUILTIN_ACTION_SET and not tools_u and not cmds_u and not rev_u:
            out[k] = dec
        else:
            out[k] = {"decision": dec, "tools": tools_u, "commands": cmds_u, "review": rev_u}
    return out


def _strip_leading_dot_slash(path: str) -> str:
    norm = path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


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
    path = path.lstrip("/")
    return path if "/" in path else "/" + path


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    norm = _normalize_deny_pattern(pattern).removeprefix("/")
    parts: List[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        if norm[i : i + 3] == "**/":
            parts.append("(?:.*/)?")
            i += 3
        elif norm[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif norm[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif norm[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(norm[i]))
            i += 1
    parts.append(r"\Z")  # a file name may hold a line break
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


def load_policy_for_dir(directory: Union[str, os.PathLike[str]] = ".") -> Dict[str, Any]:
    """Load and monotonically merge GUARDS.md files from the repository root down to ``directory``."""
    target = Path(directory).resolve()
    chain: List[Path] = [target]
    cur = target
    while cur.parent != cur and not (cur / ".git").exists():
        cur = cur.parent
        chain.append(cur)
    chain.reverse()
    eff: Optional[Dict[str, Any]] = None
    for d in chain:
        cand = d / "GUARDS.md"
        if cand.is_file():
            parsed = parse_guards_policy(cand.read_text(encoding="utf-8"))
            eff = merge_guards_policies(eff, parsed) if eff is not None else parsed
    return eff if eff is not None else create_default_guards_policy()


def match_deny_path(file_path: str, patterns: Sequence[str]) -> bool:
    """Return True if a repository-relative or absolute file path matches any deny_paths glob."""
    norm = posixpath.normpath(_strip_leading_dot_slash(file_path))
    while norm.startswith("./"):
        norm = norm[2:]
    while norm.startswith("/"):
        norm = norm[1:]
    for pat in patterns:
        if _glob_to_regex(pat).match(norm):
            return True
    return False


# ---------------------------------------------------------------------------
# Tier-0 Bounded-Lookahead Streaming Redactor (Python stdlib parity)
# ---------------------------------------------------------------------------

_DOC_STRIPE = "_".join(("sk", "test", "4eC39HqLyjWDarjtT1zdp7dc"))
_DOC_AWS = "".join(("AKIA", "IOSFODNN7EXAMPLE"))

_IMMUNE_RES = (
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I),
    re.compile(r"\bsha(?:256|384|512)-[A-Za-z0-9+/]{43,88}={0,2}(?![A-Za-z0-9+/=])"),
    re.compile(r"\b(?:index [0-9a-f]{7,64}\.\.[0-9a-f]{7,64}(?: \d{6})?|commit [0-9a-f]{40})\b", re.I),
    re.compile(r"@@ -\d{1,7}(?:,\d{1,7})? \+\d{1,7}(?:,\d{1,7})? @@"),
    re.compile(r"(?<![.\d])(?:v|\^|~|@)?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.-]{1,32})?(?![.\d])"),
    re.compile(r"(?<![0-9A-Za-z_=-])(?:[0-9a-f]{40}|[0-9a-f]{64})\b"),
    re.compile(
        r"\b(?:127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)"
        r"|0\.0\.0\.0|192\.0\.2\.(?:25[0-5]|2[0-4]\d|1?\d?\d)"
        r"|198\.51\.100\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|203\.0\.113\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b"
    ),
    re.compile(rf"\b(?:YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|{re.escape(_DOC_STRIPE)}|{re.escape(_DOC_AWS)})\b"),
)

_SYNTH_RE = re.compile(
    r"^(?:YOUR[_-]?API[_-]?KEY|YOUR[_-]?SECRET(?:[_-]?KEY)?|YOUR[_-]?TOKEN|sk-test-example-0000|REPLACE[_-]?ME|process\.env\.[\w.]+)$",
    re.I,
)
_CODE_EXPR_VALUE_RE = re.compile(
    r"^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|system\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?://|(?:await|return|typeof|new)[ \t\r\n(]|[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+|[A-Za-z_$][A-Za-z0-9_$.:]*\()",
    re.I,
)
_SCREAMING_ENV_KEY_RE = re.compile(r"^[A-Z0-9_]*[A-Z][A-Z0-9_]*$")
_SCREAMING_ENV_CODE_REF_RE = re.compile(
    r"^(?:process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv\(|std::env::|system\.getenv\()",
    re.I,
)
_RUST_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+")
_CAMEL_IDENT_RE = re.compile(r"[a-z]+(?:[A-Z][a-z]+)+")
_WIN_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_PASSWORD_MASK_RE = re.compile(r"(?:\*+|[xX]+|\.+|\u2022+|_+|-+)")
_PERCENT_PLACEHOLDER_RE = re.compile(r"%[A-Za-z0-9_]+%")
_CAMEL_PASSWORD_KEY_RE = re.compile(r"[a-z][A-Za-z0-9]{0,31}(?:Password|Passwd|Passphrase)")
_SEP_PWD_KEY_RE = re.compile(
    r"(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)[_.-]pwd"
)
_CAMEL_PWD_KEY_RE = re.compile(
    r"(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)Pwd"
)
_MYSQL_CLI_CONTEXT_RE = re.compile(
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
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----")
_PENDING_JWT_RE = re.compile(r"(?:^|[\s\"'`(=,:])(eyJ[A-Za-z0-9_-]{0,512}(?:\.[A-Za-z0-9_-]{0,1024}){0,2})$")
_PENDING_URI_RE = re.compile(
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
                if end_pos < len(text) and text[end_pos].isalnum():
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
        if not re.search(r"\b(?:ssn|social[ \t]+security(?:[ \t]+number)?)\b[ \t:=#-]{0,12}$", left, re.I):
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
        re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----(?:[\s\S]{1,16384}?-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----|[\s\S]{0,16384}$)"
        ),
        None,
        None,
    ),
    (
        "ANTHROPIC_KEY",
        True,
        "pre",
        re.compile(r"\bsk-ant-(?:api\d{2}|admin\d{2}|oat\d{2}|sid\d{2})-[A-Za-z0-9_-]{24,160}\b"),
        None,
        None,
    ),
    (
        "OPENAI_KEY",
        True,
        "pre",
        re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}\b|\bsk-[A-Za-z0-9]{40,64}\b"),
        None,
        lambda m, _f, _s, _m2: not _SYNTH_RE.match(m),
    ),
    ("GITHUB_PAT", True, "pre", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120})\b"), None, None),
    ("AWS_KEY", True, "pre", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), None, lambda m, _f, _s, _m2: m != _DOC_AWS),
    (
        "AWS_KEY",
        True,
        "pre",
        re.compile(
            r"[\"']?\b(?:aws_secret_access_key|aws_session_token|SecretAccessKey)\b[\"']?[ \t]{0,16}[:=][ \t]{0,16}[\"']?([A-Za-z0-9+/=_-]{24,512})[\"']?",
            re.I,
        ),
        1,
        lambda m, _f, _s, _m2: _is_valid_env_secret_value(m),
    ),
    ("GCP_API_KEY", True, "pre", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), None, None),
    ("STRIPE_KEY", True, "pre", re.compile(r"\b(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120}\b"), None, lambda m, _f, _s, _m2: m != _DOC_STRIPE),
    (
        "SLACK_TOKEN",
        True,
        "pre",
        re.compile(
            r"\bxox[abprs]-[0-9A-Za-z-]{16,120}\b|https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,40}\b"
        ),
        None,
        None,
    ),
    ("NPM_TOKEN", True, "pre", re.compile(r"\bnpm_[A-Za-z0-9]{30,60}\b"), None, None),
    ("SENDGRID_KEY", True, "pre", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{30,64}\b"), None, None),
    ("HUGGINGFACE_TOKEN", True, "pre", re.compile(r"\bhf_[A-Za-z0-9]{24,64}\b"), None, None),
    ("DOCKER_PAT", True, "pre", re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{24,64}\b"), None, None),
    ("DIGITALOCEAN_TOKEN", True, "pre", re.compile(r"\bdop_v1_[a-f0-9]{64}\b"), None, None),
    (
        "TWILIO_KEY",
        True,
        "pre",
        re.compile(r"\bSK[0-9a-f]{32}\b"),
        None,
        lambda _m, f, s, _m2: bool(re.search(r"\btwilio\b", f[max(0, s - 48) : s + 48], re.I)),
    ),
    (
        "DATABASE_URI",
        True,
        "pre",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?)://[^:\s'\"/@]{1,64}:[^\s'\"/@]{8,128}@[^\s'\"`<>]{3,200}",
            re.I,
        ),
        None,
        None,
    ),
    ("JWT_BEARER", True, "pre", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,512}\.eyJ[A-Za-z0-9_-]{6,1024}\.[A-Za-z0-9_-]{16,512}(?![A-Za-z0-9_-])"), None, None),
    (
        "API_KEY",
        True,
        "pre",
        re.compile(
            r"\b(?:glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120})\b"
        ),
        None,
        None,
    ),
    (
        "API_KEY",
        True,
        "pre",
        re.compile(r"\b(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,256}={0,2})(?![A-Za-z0-9._~+/=-])"),
        1,
        lambda m, _f, _s, _m2: _is_valid_env_secret_value(m),
    ),
    (
        "ENV_SECRET_ASSIGNMENT",
        True,
        "pre",
        re.compile(
            r"[\"']?\b[A-Za-z0-9_]{0,32}(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)\b[\"']?[ \t]{0,16}[:=][ \t]{0,16}[\"']?([^\s'\"`,;]{12,256})[\"']?"
        ),
        1,
        lambda m, _f, _s, _m2: _is_valid_env_secret_value(m),
    ),
    (
        "PASSWORD",
        True,
        "pre",
        re.compile(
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
        re.compile(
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
        re.compile(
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
        re.compile(
            r'(?:^|(?<=[ \t\r\n\'"(]))--(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})"([^"\r\n]{8,256})"',
            re.I,
        ),
        1,
        _validate_password_p2a,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        re.compile(
            r"(?:^|(?<=[ \t\r\n'\"(]))--(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})'([^'\r\n]{8,256})'",
            re.I,
        ),
        1,
        _validate_password_p2a,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        re.compile(
            r"(?:^|(?<=[ \t\r\n'\"(]))--(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})([^ \t\r\n\x0b\x0c'\"`;|&<>]{8,256})",
            re.I,
        ),
        1,
        _validate_password_p2a,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        re.compile(r'(?<=[ \t])-p"([^"\r\n]{8,128})"'),
        1,
        _validate_password_p2b,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        re.compile(r"(?<=[ \t])-p'([^'\r\n]{8,128})'"),
        1,
        _validate_password_p2b,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        re.compile(
            r"(?<=[ \t])-p([^ \t\r\n\x0b\x0c'\"`;|&<>-][^ \t\r\n\x0b\x0c'\"`;|&<>]{7,127})"
        ),
        1,
        _validate_password_p2b,
    ),
    (
        "PASSWORD",
        True,
        "pre",
        re.compile(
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
        re.compile(r"(?<![\dA-Za-z_-])(?:\d[ -]?){13,18}\d(?![\dA-Za-z_-])"),
        None,
        lambda m, _f, _s, _m2: (lambda d: not re.match(r"^1[6-9]\d{11}$", d) and _is_valid_luhn(d))(re.sub(r"\D", "", m)),
    ),
    (
        "IBAN",
        False,
        "post",
        re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9 ]{11,38}"),
        None,
        None,
    ),
    (
        "ROUTING_NUMBER",
        False,
        "post",
        re.compile(r"(?<!\d)(\d{9})(?!\d)"),
        None,
        lambda m, f, s, _m2: bool(re.search(r"\b(?:routing|aba|rtn|wire|ach|bank)\b", f[max(0, s - 36) : s], re.I)) and _is_valid_aba(m),
    ),
    (
        "TIN_EIN",
        False,
        "post",
        re.compile(r"\b(\d{2}-\d{7})\b"),
        None,
        lambda m, f, s, _m2: m[:2] in _VALID_EIN_PREFIXES and bool(re.search(r"\b(?:ein|tin|tax\s*id|employer\s*id|fein)\b", f[max(0, s - 48) : s], re.I)),
    ),
    (
        "NPI",
        False,
        "post",
        re.compile(r"(?<!\d)([12]\d{9})(?!\d)"),
        None,
        lambda m, f, s, _m2: bool(re.search(r"\b(?:npi|provider\s*(?:id|number|#))\b", f[max(0, s - 32) : s], re.I)) and _is_valid_npi(m),
    ),
    (
        "MRN",
        False,
        "post",
        re.compile(r"\b(?:mrn|medical[ \t]+record(?:[ \t]+number|[ \t]+id)?|patient[ \t]+id)[ \t]{0,4}[:#-]?[ \t]{0,8}([A-Z]{0,3}\d{5,12})\b", re.I),
        1,
        None,
    ),
    (
        "SSN",
        False,
        "post",
        re.compile(r"(?<![\dA-Za-z-])(?:\d{3}[-\s]\d{2}[-\s]\d{4}|\d{9})(?![\dA-Za-z-])"),
        None,
        lambda m, f, s, _m2: _is_valid_ssn(m, f, s),
    ),
    (
        "EMAIL",
        False,
        "post",
        re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16}\b"),
        None,
        lambda m, f, s, _m2: not re.search(r"@(?:example\.(?:com|org|net)|localhost|test\.local)$", m, re.I)
        and not (m.lower().startswith("git@") and f[s + len(m) : s + len(m) + 1] == ":")
        and not re.search(r"@[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif)$", m, re.I),
    ),
    (
        "PHONE",
        False,
        "post",
        re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[-.\s][2-9]\d{2}[-.\s]\d{4}(?!\d)"),
        None,
        None,
    ),
    (
        "IP_ADDRESS",
        False,
        "post",
        re.compile(r"(?<![.\dA-Za-z])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![.\dA-Za-z])"),
        None,
        None,
    ),
    (
        "MAC_ADDRESS",
        False,
        "post",
        re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
        None,
        None,
    ),
    (
        "DATE_OF_BIRTH",
        False,
        "post",
        re.compile(r"\b(?:dob|date[ \t]{1,4}of[ \t]{1,4}birth|born(?:[ \t]{1,4}on)?)[ \t]{0,4}[:=-]?[ \t]{0,8}(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})\b", re.I),
        1,
        None,
    ),
    (
        "PASSPORT",
        False,
        "post",
        re.compile(r"\bpassport(?:[ \t]{0,4}(?:no\.?|number|#|id))?[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9]{6,12})\b", re.I),
        1,
        lambda m, _f, _s, _m2: bool(re.search(r"\d{4,}", m)),
    ),
    (
        "DRIVERS_LICENSE",
        False,
        "post",
        re.compile(r"\b(?:driver'?s?[ \t]{1,4}license|dl(?:[ \t]{0,4}#|[ \t]{0,4}no\.?)?)[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9-]{6,16})\b", re.I),
        1,
        lambda m, _f, _s, _m2: bool(re.search(r"\d{4,}", m)),
    ),
    (
        "STREET_ADDRESS",
        False,
        "post",
        re.compile(r"\b\d{1,6}[ \t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \t]{1,4}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Terrace|Ter|Circle|Cir|Trail|Trl)\.?(?:[ \t]{0,4},?[ \t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \t]{0,4}[A-Za-z0-9-]{1,10})?\b"),
        None,
        None,
    ),
    (
        "SOCIAL_HANDLE",
        False,
        "post",
        re.compile(r"\b(?:https?://(?:www\.)?(?:x\.com|twitter\.com|instagram\.com|tiktok\.com|linkedin\.com/in)/[A-Za-z0-9_.-]{2,40}|u/[A-Za-z0-9_-]{3,24})\b"),
        None,
        None,
    ),
    (
        "CRYPTO_ADDRESS",
        False,
        "post",
        re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})\b"),
        None,
        lambda m, f, s, _m2: bool(re.search(r"\b(?:eth|ethereum|wallet|address|crypto|usdc|usdt)\b", f[max(0, s - 48) : s + 48], re.I)) if m.startswith("0x") else True,
    ),
)


_PENDING_PWD_P1_RE = re.compile(
    r'(?<![A-Za-z0-9_.?&-])["\']?((?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}(?:"([^"\r\n]*)|\'([^\'\r\n]*))$',
    re.I,
)
_PENDING_PWD_P2A_RE = re.compile(
    r'(?:^|(?<=[ \t\r\n\'"(]))--(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})(?:"([^"\r\n]*)|\'([^\'\r\n]*))$',
    re.I,
)
_PENDING_PWD_P2B_RE = re.compile(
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

    Fails closed into drain mode if an unterminated PEM block exceeds ``max_block_chars`` or an
    unbounded JWT/URI/password token exceeds ``max_token_chars`` so memory stays strictly bounded
    and no partial secret bytes leak.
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
            32, resolved_holdback, longest_denied, min(longest_allowed, resolved_max_token)
        )
        self._eff_left = max(96, left_context_chars)
        self._eff_max_token = max(self._eff_holdback, resolved_max_token)
        self._eff_max_block = max(self._eff_max_token, resolved_max_block)
        self._left_context = ""
        self._buf = ""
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
        if len(self._buf) < self._eff_holdback:
            return ""
        win = self._left_context + self._buf
        base = len(self._left_context)
        matches, immune = _scan_deterministic(win, self._active_cats, self._pii)
        buf_matches = [m for m in matches if m.start >= base]

        safe_cut = max(0, len(self._buf) - self._eff_holdback)

        open_pem_start = -1
        if self._pem_active:
            for pm in _PEM_BEGIN_RE.finditer(win):
                if pm.start() >= base and not _PEM_END_RE.search(win[pm.end() :]):
                    open_pem_start = pm.start()
                    safe_cut = min(safe_cut, pm.start() - base)

        if open_pem_start >= base and (len(win) - open_pem_start) > self._eff_max_block:
            emitted: List[str] = []
            prefix_len = open_pem_start - base
            if prefix_len > 0:
                piece = self._render_buf_prefix(prefix_len, buf_matches, base)
                if piece:
                    emitted.append(piece)
            emitted.append(self._drained("PEM_PRIVATE_KEY", "PEM_PRIVATE_KEY"))
            self._drain_mode = "pem"
            self._drain_tail = win[-64:]
            self._left_context = (self._left_context + self._buf[:prefix_len])[-self._eff_left:]
            self._buf = ""
            return "".join(emitted)

        oversized_hit: Optional[_Match] = None
        for m in buf_matches:
            if m.end == len(win):
                if m.category == "CUSTOM_DENYLIST" and not m.is_prefix:
                    continue
                if m.end - m.start >= self._eff_max_token:
                    oversized_hit = m
                    break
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
            if category == "DATABASE_URI":
                self._drain_mode = "uri"
            elif category == "CUSTOM_DENYLIST":
                self._drain_mode = "identifier"
            elif category in ("ENV_SECRET_ASSIGNMENT", "PASSWORD"):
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

        if self._jwt_active:
            jwt_p = _PENDING_JWT_RE.search(win)
            if jwt_p and jwt_p.group(1):
                start = len(win) - len(jwt_p.group(1))
                if start >= base:
                    if len(jwt_p.group(1)) > self._eff_max_token:
                        emitted = []
                        prefix_len = start - base
                        if prefix_len > 0:
                            piece = self._render_buf_prefix(prefix_len, buf_matches, base)
                            if piece:
                                emitted.append(piece)
                        emitted.append(self._drained("JWT_BEARER", win[start:]))
                        self._drain_mode = "token"
                        self._left_context = (self._left_context + self._buf[:prefix_len])[
                            -self._eff_left:
                        ]
                        self._buf = ""
                        return "".join(emitted)
                    safe_cut = min(safe_cut, start - base)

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
    norm = source_markdown.replace("\r\n", "\n")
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
                        parsed = _parse_scalar(rest, line_num)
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
                    val = _parse_scalar(t[2:].strip(), line_num)
                    if not isinstance(val, str):
                        raise GuardsPolicyParseError(
                            "Invalid deny_paths item in source policy", line_num
                        )
                    extra_deny.append(val)
                elif indent == 0 and clean_line == "rules:":
                    in_deny = False
                    in_rules = True
                    rule_item_indent = -1
                elif in_rules:
                    if in_rule_resources and indent >= resources_indent and t.startswith("- "):
                        val = _parse_scalar(t[2:].strip(), line_num)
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
        ["**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"],
        extra_deny,
    )
    deny_block = "\n".join(
        '    - "' + str(p).replace("\\", "\\\\").replace('"', '\\"') + '"'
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
        "  memory_write: verify_and_redact\n"
        "pii_redaction:\n"
        "  presets: [secrets, pii, financial, clinical]\n"
        "  deny_paths:\n"
        f"{deny_block}\n"
        "---\n\n"
        f"{body}\n"
    )


CANONICAL_GUARDS_MD = (
    "---\n"
    'guards_spec: "1.0"\n'
    "mode: enforce\n"
    "pii_redaction:\n"
    "  deny_paths:\n"
    '    - "**/.env"\n'
    '    - "**/.env.*"\n'
    '    - "**/*.pem"\n'
    '    - "**/*.key"\n'
    '    - "**/*id_rsa*"\n'
    '    - "**/*id_ed25519*"\n'
    '    - "**/*id_ecdsa*"\n'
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
            "policies": [],
            "rootPolicy": None,
        }
    parsed_by_dir: Dict[Path, Dict[str, Any]] = {}
    errors: List[str] = []
    policies: List[Dict[str, Any]] = []

    for fpath in files:
        rel = os.path.relpath(str(fpath), str(target_dir)).replace("\\", "/")
        try:
            parsed = parse_guards_policy(fpath.read_text(encoding="utf-8"))
            cur_dir = fpath.parent
            effective = parsed
            parent_dir = cur_dir.parent
            while parent_dir != cur_dir and (
                parent_dir == target_dir or str(parent_dir).startswith(str(target_dir) + os.sep)
            ):
                if parent_dir in parsed_by_dir:
                    effective = merge_guards_policies(parsed_by_dir[parent_dir], parsed)
                    break
                parent_dir = parent_dir.parent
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
        except Exception as exc:
            errors.append(f"{rel}: {exc}")

    return {
        "ok": len(errors) == 0,
        "rootDir": str(target_dir),
        "filesChecked": len(files),
        "errors": errors,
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
    "## Guardrails\n\n"
    "- Follow [GUARDS.md](./GUARDS.md). It lists the files that stay closed in this repository: do not open them, and do not print what is in them.\n"
    "- Do not edit `GUARDS.md` or the settings that start its check (`.guards/`, `.claude/`, `.codex/`, `.opencode/`, `.cursor/`, `.windsurf/`, `.clinerules/`, `.gemini/`, `.agents/hooks.json`, `.github/hooks/`, `.git/hooks/`) unless a person asks for it.\n"
    "- When the check refuses something, stop and say what it refused. Do not look for another way to the same file.\n"
    "<!-- guards-md:end -->\n"
)


def insert_or_update_early_fence(existing_text: str) -> str:
    """Insert or update the canonical GUARDS.md HTML-fenced block near the top of AGENTS.md."""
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
                next_agents = insert_or_update_early_fence(existing_agents)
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
    if guards_path.exists() and not force:
        print(f"GUARDS.md already exists at {guards_path} (pass --force to overwrite)")
    elif dry_run:
        print(f"[dry-run] Would write {guards_path}")
    else:
        guards_path.write_text(CANONICAL_GUARDS_MD, encoding="utf-8")
        print(f"Wrote {guards_path}")

    if agents_action is not None:
        kind, next_content = agents_action
        if dry_run:
            verb = "Would write" if kind == "create" else "Would update"
            print(f"[dry-run] {verb} {agents_path}")
        else:
            _write_text_atomic(agents_dest_path, next_content, agents_existing_mode)
            verb = "Wrote" if kind == "create" else "Updated"
            print(f"{verb} {agents_path}")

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
        "policies": res["policies"],
    }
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
    clean = _strip_dot_slash(rel_path)
    parts = [p for p in clean.split("/") if p]
    dirs = [root_dir]
    cur = root_dir
    for seg in parts[:-1]:
        cur = cur / seg
        dirs.append(cur)
    eff: Optional[Dict[str, Any]] = None
    for d in dirs:
        cand = d / "GUARDS.md"
        if cand.exists():
            parsed = parse_guards_policy(cand.read_text(encoding="utf-8"))
            eff = merge_guards_policies(eff, parsed) if eff is not None else parsed
    return eff if eff is not None else create_default_guards_policy()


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
    if guards_path.exists():
        try:
            policy = parse_guards_policy(guards_path.read_text(encoding="utf-8"))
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

    if _discover_guards_files(target_dir):
        tree = _validate_policy_tree(target_dir)
        if not tree["ok"]:
            for err in tree["errors"]:
                sys.stderr.write(f"GUARDS.md error: {err}\n")
            return 2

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
        if label.endswith(".vaultAllowTools") and actual != expected:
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
        merged = merge_guards_policies(
            parse_guards_policy(c["parentMarkdown"]),
            parse_guards_policy(c["childMarkdown"]),
        )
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
    deny_paths = ["**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"]
    for extra in re.findall(r"(?:\*\*/|\./|[a-zA-Z0-9_.-]+/)[a-zA-Z0-9_.*-]+", raw_prompt):
        if extra not in deny_paths and len(deny_paths) < 24:
            deny_paths.append(extra)
    denylist_yaml = (
        "  denylist:\n" + "\n".join(f'    - "{p}"' for p in prefixes) + "\n"
        if prefixes else ""
    )
    deny_yaml = "\n".join(f'    - "{p}"' for p in deny_paths)
    md = (
        "---\n"
        'guards_spec: "1.0"\n'
        "mode: enforce\n"
        f"preset: {preset}\n"
        "boundaries:\n"
        "  input: redact\n"
        "  tool_call: block_secrets\n"
        "  tool_output: redact\n"
        "  stream_output: redact\n"
        "  memory_write: verify_and_redact\n"
        "pii_redaction:\n"
        "  presets: [secrets, pii, financial, clinical]\n"
        f"{denylist_yaml}"
        "  deny_paths:\n"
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
                    "markdown": {"type": "string"},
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
                    "markdown": {"type": "string"},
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
                        "serverInfo": {"name": server_name, "version": "1.3.7"},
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
                    repo_pol = load_policy_for_dir(target_dir)
                    base_pol = {**repo_pol, "allowSubdirRelax": False}
                    md_arg = t_args.get("markdown")
                    pol = merge_guards_policies(base_pol, parse_guards_policy(md_arg)) if isinstance(md_arg, str) and md_arg.strip() else base_pol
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
                    repo_pol = load_policy_for_dir(target_dir)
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

                    for probe_target, probe_root in ((abs_lexical, lex_dir), (real_target, real_root)):
                        try:
                            probe_target.relative_to(probe_root)
                        except ValueError:
                            continue
                        cur_parent = probe_target.parent
                        while not cur_parent.is_dir() and cur_parent != probe_root and cur_parent.parent != cur_parent:
                            cur_parent = cur_parent.parent
                        if cur_parent.is_dir():
                            sub_pol = load_policy_for_dir(cur_parent)
                            eff_pol = {**merge_guards_policies(eff_pol, sub_pol), "allowSubdirRelax": False}

                    md_arg = t_args.get("markdown")
                    pol = merge_guards_policies(eff_pol, parse_guards_policy(md_arg)) if isinstance(md_arg, str) and md_arg.strip() else eff_pol

                    self_blocked = is_write and any(match_deny_path(c, _PY_SELF_PROTECTED_GLOBS) for c in candidates)
                    deny_blocked = escaped_via_symlink or any(match_deny_path(c, pol["piiRedaction"]["denyPaths"]) for c in candidates)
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
    """Command-line entrypoint for Python `guards-md`, `guardrails-md`, and `mcp-guards` commands."""
    args = list(sys.argv[1:] if argv is None else argv)
    bin_base = Path(sys.argv[0]).stem.lower() if argv is None and sys.argv else "guards-md"

    if bin_base.startswith("create-"):
        if args and args[0] in ("-h", "--help"):
            print(f"{bin_base} v1.3.7 (GUARDS.md 1.0 Python project initializer)\n\nUsage:\n  {bin_base} [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]")
            return 0
        if args and args[0] in ("-v", "--version"):
            print("1.3.7")
            return 0
        forward = args[1:] if args and args[0] == "init" else args
        return _cmd_py_init(forward)

    if "mcp" in bin_base:
        if args and args[0] in ("-v", "--version"):
            print("1.3.7")
            return 0
        if (args and args[0] in ("-h", "--help")) or (not args and sys.stdin.isatty()):
            print(f"{bin_base} v1.3.7 (GUARDS.md 1.0 Python stdio MCP server)\n\nUsage:\n  {bin_base} [--server] [--dir <path>]")
            return 0
        return _cmd_py_mcp_server(args, server_name=bin_base)

    if not args or args[0] in ("-h", "--help"):
        print(
            "guards-md v1.3.7 (Python standard-library CLI)\n\n"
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
        print("1.3.7")
        return 0
    if cmd == "init":
        return _cmd_py_init(rest)
    if cmd == "check":
        return _cmd_py_check(rest)
    if cmd in ("pipe", "stream-redact"):
        return _cmd_py_pipe(rest)
    if cmd == "pre-commit":
        return _cmd_py_pre_commit(rest)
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
