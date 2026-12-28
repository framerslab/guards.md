"""Conformance test suite for the zero-dependency Python GUARDS.md 1.0 reference implementation."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

import guards_md


REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_PATH = REPO_ROOT / "conformance" / "guards-md-v1" / "fixtures.json"
ROOT_GUARDS_PATH = REPO_ROOT / "GUARDS.md"


def _split_chunks(text: str, mode: str) -> List[str]:
    if mode == "1-byte":
        return [text[i : i + 1] for i in range(len(text))]
    if mode == "3-byte":
        return [text[i : i + 3] for i in range(0, len(text), 3)]
    state = 1337
    out: List[str] = []
    i = 0
    while i < len(text):
        state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
        step = 1 + (state % 7)
        out.append(text[i : i + step])
        i += step
    return out


class GuardsMdConformanceTest(unittest.TestCase):
    fixtures: Dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))

    def _assert_subset(self, actual: Any, expected: Any, context: str) -> None:
        if isinstance(expected, dict):
            self.assertIsInstance(actual, dict, context)
            if context.endswith(".vaultAllowTools"):
                self.assertEqual(actual, expected, context)
                return
            for k, v in expected.items():
                self.assertIn(k, actual, f"{context}: missing key {k}")
                self._assert_subset(actual[k], v, f"{context}.{k}")
        else:
            self.assertEqual(actual, expected, context)

    def test_root_guards_md_parses(self) -> None:
        raw = ROOT_GUARDS_PATH.read_text(encoding="utf-8")
        policy = guards_md.parse_guards_policy(raw)
        self.assertEqual(policy["guardsSpec"], "1.0")
        self.assertEqual(policy["mode"], "enforce")
        self.assertEqual(policy["boundaries"]["toolCall"], "block_secrets")
        self.assertIn("**/.env", policy["piiRedaction"]["denyPaths"])

    def test_parse_valid_fixtures(self) -> None:
        for case in self.fixtures["parseValid"]:
            with self.subTest(case=case["id"]):
                parsed = guards_md.parse_guards_policy(case["markdown"])
                self._assert_subset(parsed, case["expected"], case["id"])

    def test_parse_invalid_fixtures(self) -> None:
        for case in self.fixtures["parseInvalid"]:
            with self.subTest(case=case["id"]):
                with self.assertRaises(guards_md.GuardsPolicyParseError):
                    guards_md.parse_guards_policy(case["markdown"])
                safe = guards_md.parse_guards_policy_safe(case["markdown"])
                self.assertFalse(safe["ok"])
                self.assertEqual(safe["policy"]["mode"], "enforce")

    def test_merge_monotonic_fixtures(self) -> None:
        for case in self.fixtures["mergeMonotonic"]:
            with self.subTest(case=case["id"]):
                parent = guards_md.parse_guards_policy(case["parentMarkdown"])
                child = guards_md.parse_guards_policy(case["childMarkdown"])
                merged = guards_md.merge_guards_policies(parent, child)
                if "expected" in case:
                    self._assert_subset(merged, case["expected"], case["id"])
                if "expectedContainsCategories" in case:
                    cats = merged["piiRedaction"].get("categories", [])
                    for expected_cat in case["expectedContainsCategories"]:
                        self.assertIn(expected_cat, cats, case["id"])

    def test_deny_path_fixtures(self) -> None:
        for case in self.fixtures["denyPathCases"]:
            with self.subTest(path=case["path"]):
                self.assertEqual(
                    guards_md.match_deny_path(case["path"], case["patterns"]),
                    case["denied"],
                )

    def test_streaming_partition_equivalence_fixtures(self) -> None:
        for case in self.fixtures["streamingVectors"]:
            payload = "".join(case["payloadParts"])
            expected = case["expected"]
            with self.subTest(case=case["id"]):
                self.assertEqual(guards_md.redact_one_pass(payload), expected)
                for mode in ("1-byte", "3-byte", "random"):
                    streamed = "".join(guards_md.guard_stream(_split_chunks(payload, mode)))
                    self.assertEqual(streamed, expected, f"{case['id']} failed on {mode}")

    def test_convert_guardrails_md_fixtures(self) -> None:
        for case in self.fixtures["convertGuardrailsCases"]:
            with self.subTest(case=case["id"]):
                converted = guards_md.convert_guardrails_md(case["sourceMarkdown"])
                parsed = guards_md.parse_guards_policy(converted)
                self.assertEqual(parsed["mode"], case["expectedMode"])
                self.assertIn(case["expectedBodyContains"], converted)
                for pat in case.get("expectedDenyPathsContain", []):
                    self.assertIn(pat, parsed["piiRedaction"]["denyPaths"])

    def test_pem_drain_preserves_footer_boundary_context(self) -> None:
        pem_begin = "-----" + "BEGIN PRIVATE KEY" + "-----"
        pem_end = "-----" + "END PRIVATE KEY" + "-----"
        following_key = "sk-" + "proj-" + ("B" * 24)
        chunks = [
            "x" + pem_begin + "\n" + ("A" * 4096),
            pem_end + following_key + " ",
        ]
        self.assertEqual(
            "".join(guards_md.guard_stream(chunks)),
            "x[PEM_PRIVATE_KEY_REDACTED][OPENAI_KEY_REDACTED] ",
        )
        split_footer_chunks = [
            "x" + pem_begin + "\n" + ("A" * 4096),
            pem_end,
            following_key + " ",
        ]
        self.assertEqual(
            "".join(guards_md.guard_stream(split_footer_chunks)),
            "x[PEM_PRIVATE_KEY_REDACTED][OPENAI_KEY_REDACTED] ",
        )

    def test_uri_drain_preserves_semicolon_password_redaction(self) -> None:
        chunks = [
            "postgres://u:" + ("A" * 80),
            ";" + ("B" * 20) + "@db/app ",
        ]
        expected = guards_md.redact_one_pass("".join(chunks))
        self.assertEqual(expected, "[DATABASE_URI_REDACTED] ")
        streamed = "".join(
            guards_md.guard_stream(chunks, holdback_chars=32, max_token_chars=64)
        )
        self.assertEqual(streamed, expected)

        jwt_chunks = [
            "eyJhbGciOiJIUzI1NiJ9." + ("a" * 80),
            ";next=ok",
        ]
        self.assertEqual(
            "".join(guards_md.guard_stream(jwt_chunks, holdback_chars=32, max_token_chars=64)),
            "[JWT_BEARER_REDACTED];next=ok",
        )

    def test_iban_trailing_currency_and_cctld_emails_and_case_insensitive_paths(self) -> None:
        self.assertEqual(guards_md.redact_one_pass("Account BE68539007547034"), "Account [IBAN]")
        self.assertEqual(guards_md.redact_one_pass("Account BE68539007547034 USD"), "Account [IBAN] USD")
        self.assertEqual(guards_md.redact_one_pass("Account BE68 5390 0754 7034 EUR"), "Account [IBAN] EUR")
        self.assertEqual(
            "".join(guards_md.guard_stream(_split_chunks("Account BE68539007547034 USD", "3-byte"))),
            "Account [IBAN] USD",
        )
        self.assertEqual(guards_md.redact_one_pass("Contact alice@company.rs or bob@agency.py"), "Contact [EMAIL] or [EMAIL]")
        self.assertTrue(guards_md.match_deny_path(".ENV.production", ["**/.env.*"]))
        self.assertTrue(guards_md.match_deny_path("packages/api/.Env.Local", ["**/.env.*"]))

    def test_widened_secret_formats_streaming(self) -> None:
        samples = [
            ("aws_secret_access_key = " + ("q7Zr" * 10), "[AWS_KEY_REDACTED]"),
            ('"SecretAccessKey": "' + ("k9Lm" * 10) + '"', "[AWS_KEY_REDACTED]"),
            ("AWS_SESSION_TOKEN=" + ("S8nP" * 95), "[AWS_KEY_REDACTED]"),
            ("CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-" + ("aB3d" * 24), "[ANTHROPIC_KEY_REDACTED]"),
            ("GITLAB_TOKEN=glpat-" + ("Xy7K" * 6), "[API_KEY_REDACTED]"),
            ("GOOGLE_SECRET=GOCSPX-" + ("mN4p" * 7), "[API_KEY_REDACTED]"),
            ("XAI_KEY=xai-" + ("rT8v" * 20), "[API_KEY_REDACTED]"),
            ("GROQ_KEY=gsk_" + ("wZ2k" * 13), "[API_KEY_REDACTED]"),
            ("https://hooks.slack.com/services/T12345678/B87654321/" + ("AbCdEf12" * 3), "[SLACK_TOKEN_REDACTED]"),
            ("POSTGRES_PASSWORD=correct-horse-battery-staple", "[ENV_SECRET_ASSIGNMENT_REDACTED]"),
            ("DB_PASSWORD=Tr0ub4dor&3!xK#9pLq$2", "[ENV_SECRET_ASSIGNMENT_REDACTED]"),
            ('apiKey: "' + ("Zy9X" * 10) + '"', "[ENV_SECRET_ASSIGNMENT_REDACTED]"),
            ('"client_secret": "' + ("Lm4N" * 10) + '"', "[ENV_SECRET_ASSIGNMENT_REDACTED]"),
            ("AccountKey=" + ("Pq7R" * 21) + "==", "[ENV_SECRET_ASSIGNMENT_REDACTED]"),
            ("Authorization: Basic " + ("Uv5W" * 10) + "==", "[API_KEY_REDACTED]"),
            ("git clone https://deploy:" + ("Gh6J" * 5) + "@git.internal.corp/repo.git", "[DATABASE_URI_REDACTED]"),
            ("SSN: 412889341", "[SSN]"),
        ]
        for raw_line, expected_tag in samples:
            full_text = f"Config line:\n{raw_line}\nEnd.\n"
            one_pass = guards_md.redact_one_pass(full_text)
            self.assertIn(expected_tag, one_pass, raw_line)
            chunks_16 = [full_text[i : i + 16] for i in range(0, len(full_text), 16)]
            streamed = "".join(guards_md.guard_stream(chunks_16))
            self.assertEqual(streamed, one_pass, f"Streaming mismatch on {raw_line[:32]}")

    def test_top_level_schema_key_accepted(self) -> None:
        doc = (
            "---\n"
            '"$schema": "https://www.guards.md/schemas/guards.policy.schema.json"\n'
            'guards_spec: "1.0"\n'
            "mode: enforce\n"
            "---\n"
        )
        parsed = guards_md.parse_guards_policy(doc)
        self.assertEqual(parsed["guardsSpec"], "1.0")
        self.assertEqual(parsed["mode"], "enforce")

        bad_schema = "---\n$schema: 123\nguards_spec: \"1.0\"\n---\n"
        with self.assertRaises(guards_md.GuardsPolicyParseError):
            guards_md.parse_guards_policy(bad_schema)

    def test_cli_main_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            buf_init = io.StringIO()
            with contextlib.redirect_stdout(buf_init):
                rc_init = guards_md.main(["init", "--dir", str(tmp_path)])
            self.assertEqual(rc_init, 0)
            self.assertTrue((tmp_path / "GUARDS.md").exists())

            buf_check = io.StringIO()
            with contextlib.redirect_stdout(buf_check):
                rc_check = guards_md.main(["check", str(tmp_path), "--json"])
            self.assertEqual(rc_check, 0)
            check_data = json.loads(buf_check.getvalue())
            self.assertTrue(check_data["ok"])
            self.assertEqual(check_data["filesChecked"], 1)

            secret_tok = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
            fake_stdin = io.StringIO(f"token={secret_tok}\n")
            buf_pipe = io.StringIO()
            with mock.patch("sys.stdin", fake_stdin), contextlib.redirect_stdout(buf_pipe):
                rc_pipe = guards_md.main(["pipe", "--dir", str(tmp_path)])
            self.assertEqual(rc_pipe, 0)
            self.assertIn("[OPENAI_KEY_REDACTED]", buf_pipe.getvalue())
            self.assertNotIn(secret_tok[:12], buf_pipe.getvalue())

            clean_file = tmp_path / "clean.py"
            clean_file.write_text("x = 42\n", encoding="utf-8")
            self.assertEqual(
                guards_md.main(["pre-commit", "--dir", str(tmp_path), "--files", str(clean_file)]),
                0,
            )

            leak_file = tmp_path / "leak.py"
            leak_file.write_text(f"API={secret_tok}\n", encoding="utf-8")
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_leak = guards_md.main(["pre-commit", "--dir", str(tmp_path), "--files", str(leak_file)])
            self.assertEqual(rc_leak, 1)
            self.assertIn("OPENAI_KEY", err_buf.getvalue())

            legacy_file = tmp_path / "GUARDRAILS.md"
            legacy_file.write_text("# Legacy\n\n- Keep credentials out of outputs.\n", encoding="utf-8")
            conv_buf = io.StringIO()
            with contextlib.redirect_stdout(conv_buf):
                rc_conv = guards_md.main(["convert-guardrails", str(legacy_file), "--dry-run"])
            self.assertEqual(rc_conv, 0)
            self.assertIn('guards_spec: "1.0"', conv_buf.getvalue())

            conf_buf = io.StringIO()
            with contextlib.redirect_stdout(conf_buf):
                rc_conf = guards_md.main(["verify-conformance", "--fixtures", str(FIXTURES_PATH)])
            self.assertEqual(rc_conf, 0)
            self.assertIn("CONFORMANCE PASS: 42 checks", conf_buf.getvalue())

            # Unknown --* flags fail closed across subcommands
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(guards_md.main(["pipe", "--unknown-flag"]), 1)
                self.assertEqual(guards_md.main(["convert-guardrails", str(legacy_file), "--unknown-flag"]), 1)
                self.assertEqual(guards_md.main(["verify-conformance", "--unknown-flag"]), 1)

    def test_monotonic_tool_call_merge_and_oversized_denylist_and_split_ansi_pipe(self) -> None:
        parent = guards_md.parse_guards_policy(
            '---\nguards_spec: "1.0"\nboundaries:\n  tool_call: block_secrets\n---\n'
        )
        child = guards_md.parse_guards_policy(
            '---\nguards_spec: "1.0"\nboundaries:\n  tool_call: redact\n---\n'
        )
        merged = guards_md.merge_guards_policies(parent, child)
        self.assertEqual(merged["boundaries"]["toolCall"], "block")

        oversized = "X" * 90
        with self.assertRaises(guards_md.GuardsPolicyParseError):
            guards_md.parse_guards_policy(
                f'---\nguards_spec: "1.0"\npii_redaction:\n  max_token_chars: 64\n  denylist: ["{oversized}"]\n---\n'
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "GUARDS.md").write_text(guards_md.CANONICAL_GUARDS_MD, encoding="utf-8")
            sub = tmp_path / "packages" / "payments"
            sub.mkdir(parents=True)
            (sub / "GUARDS.md").write_text(
                '---\nguards_spec: "1.0"\npii_redaction:\n  deny_paths: ["**/vault.secret"]\n---\n',
                encoding="utf-8",
            )
            secret_file = sub / "vault.secret"
            secret_file.write_text("placeholder\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                rc_child_deny = guards_md.main(
                    ["pre-commit", "--dir", str(tmp_path), "--files", str(secret_file)]
                )
            self.assertEqual(rc_child_deny, 1)

            # Split ANSI SGR sequence across 64-char read boundary in pipe
            secret_tok = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
            pad = ("a" * 61) + "="
            ansi_payload = f"{pad}\x1b[31m{secret_tok}\x1b[0m\n"
            buf_ansi = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(ansi_payload)), contextlib.redirect_stdout(buf_ansi):
                rc_ansi = guards_md.main(["pipe", "--dir", str(tmp_path)])
            self.assertEqual(rc_ansi, 0)
            self.assertIn("[OPENAI_KEY_REDACTED]", buf_ansi.getvalue())
            self.assertNotIn(secret_tok[:10], buf_ansi.getvalue())

    def test_dot_dir_policy_symlink_own_policy_per_finding_mode_and_git_unescape(self) -> None:
        self.assertEqual(
            guards_md.unescape_git_diff_path('"caf\\303\\251/data.txt"'),
            "café/data.txt",
        )
        self.assertEqual(
            guards_md.unescape_git_diff_path('"b/caf\\303\\251/GUARDS.md"', strip_b_prefix=True),
            "café/GUARDS.md",
        )
        self.assertEqual(
            guards_md.unescape_git_diff_path('"dir\\\\sub/\\"quoted\\".txt"'),
            'dir\\sub/"quoted".txt',
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Root dry-run policy; .config and strict child directories tighten to enforce
            (tmp_path / "GUARDS.md").write_text(
                '---\nguards_spec: "1.0"\nmode: dry-run\n---\n',
                encoding="utf-8",
            )

            # 1. Leading-dot directory (.config/GUARDS.md) must resolve even with ./.config/... argument
            dot_cfg = tmp_path / ".config"
            dot_cfg.mkdir()
            (dot_cfg / "GUARDS.md").write_text(
                '---\nguards_spec: "1.0"\nmode: enforce\npii_redaction:\n  deny_paths: ["**/vault.secret"]\n---\n',
                encoding="utf-8",
            )
            dot_secret = dot_cfg / "vault.secret"
            dot_secret.write_text("x=1\n", encoding="utf-8")
            old_cwd = os.getcwd()
            try:
                os.chdir(str(tmp_path))
                with contextlib.redirect_stderr(io.StringIO()):
                    rc_dot = guards_md.main(["pre-commit", "--dir", str(tmp_path), "--files", "./.config/vault.secret"])
            finally:
                os.chdir(old_cwd)
            self.assertEqual(rc_dot, 1)

            # 2. Symlink own-location policy: payments/GUARDS.md denies **/link.txt while target ../safe.txt is clean
            safe_file = tmp_path / "safe.txt"
            safe_file.write_text("ok = 1\n", encoding="utf-8")
            payments = tmp_path / "payments"
            payments.mkdir()
            (payments / "GUARDS.md").write_text(
                '---\nguards_spec: "1.0"\nmode: enforce\npii_redaction:\n  deny_paths: ["**/link.txt"]\n---\n',
                encoding="utf-8",
            )
            sym_path = payments / "link.txt"
            os.symlink("../safe.txt", str(sym_path))
            with contextlib.redirect_stderr(io.StringIO()):
                rc_sym_own = guards_md.main(["pre-commit", "--dir", str(tmp_path), "--files", str(sym_path)])
            self.assertEqual(rc_sym_own, 1)

            # Reverse symlink check: root symlink pointing into .config/vault.secret blocked by target directory policy
            rev_sym = tmp_path / "sneaky_ref.txt"
            os.symlink(".config/vault.secret", str(rev_sym))
            with contextlib.redirect_stderr(io.StringIO()):
                rc_sym_target = guards_md.main(["pre-commit", "--dir", str(tmp_path), "--files", str(rev_sym)])
            self.assertEqual(rc_sym_target, 1)

            # 3. Per-finding dry-run vs enforce: dry-run root violation + clean enforce child file MUST exit 0
            strict_dir = tmp_path / "strict"
            strict_dir.mkdir()
            (strict_dir / "GUARDS.md").write_text(
                '---\nguards_spec: "1.0"\nmode: enforce\n---\n',
                encoding="utf-8",
            )
            secret_tok = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
            root_leak = tmp_path / "root_leak.py"
            root_leak.write_text(f"KEY = '{secret_tok}'\n", encoding="utf-8")
            strict_clean = strict_dir / "clean.py"
            strict_clean.write_text("clean = True\n", encoding="utf-8")
            dry_err = io.StringIO()
            with contextlib.redirect_stderr(dry_err):
                rc_dry_only = guards_md.main(
                    ["pre-commit", "--dir", str(tmp_path), "--files", str(root_leak), str(strict_clean)]
                )
            self.assertEqual(rc_dry_only, 0)
            self.assertIn("[dry-run]", dry_err.getvalue())

            # Enforce child violation MUST exit 1
            strict_leak = strict_dir / "leak.py"
            strict_leak.write_text(f"KEY = '{secret_tok}'\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                rc_strict_leak = guards_md.main(
                    ["pre-commit", "--dir", str(tmp_path), "--files", str(root_leak), str(strict_leak)]
                )
            self.assertEqual(rc_strict_leak, 1)


if __name__ == "__main__":
    unittest.main()
