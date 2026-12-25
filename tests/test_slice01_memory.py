"""Synthetic, isolated unit tests for Casio Slice 1 (Groups A-F).

Uses tempfile.TemporaryDirectory() as CASIO_ROOT (zero F:\\ access, zero network calls,
zero subprocess launches). DO NOT run until authorized after static audit.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import bg_workers
import context_store
import security_policy


class TestSlice01MemoryAndSafety(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._prev_env = {
            "CASIO_ROOT": os.environ.get("CASIO_ROOT"),
            "OPENCODE_API_KEY": os.environ.pop("OPENCODE_API_KEY", None),
            "OPENCODE_API_URL": os.environ.pop("OPENCODE_API_URL", None),
        }
        os.environ["CASIO_ROOT"] = self._tmp.name

    def tearDown(self) -> None:
        for key, val in self._prev_env.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val
        self._tmp.cleanup()

    # GROUP A — Atomic persistence
    def test_memory_append_atomic_and_replace_failure_recovery(self) -> None:
        first = context_store.memory_append("active", "Initial locked architecture.")
        self.assertTrue(first["ok"])
        mem_path = Path(self._tmp.name) / "memory" / "active_memory.md"
        before_text = mem_path.read_text(encoding="utf-8")

        with mock.patch("os.replace", side_effect=OSError("simulated replace failure")):
            with self.assertRaises(OSError):
                context_store.memory_append("active", "Should fail atomically.")

        self.assertEqual(mem_path.read_text(encoding="utf-8"), before_text)
        self.assertEqual(list(mem_path.parent.glob("*.tmp")), [])

    def test_memory_append_rescrubs_existing_content(self) -> None:
        mem_path = Path(self._tmp.name) / "memory" / "short_term_fast.md"
        mem_path.parent.mkdir(parents=True, exist_ok=True)
        mem_path.write_text("# header\n- old sk-1234567890abcdefghijklmnop\n", encoding="utf-8")
        res = context_store.memory_append("short_term", "Clean new entry.")
        self.assertTrue(res["ok"])
        self.assertEqual(res.get("warning_code"), "SECRET_BLOCKED")
        self.assertNotIn("sk-1234567890", mem_path.read_text(encoding="utf-8"))

    # GROUP B — Secret protection
    def test_secret_patterns_and_env_assignments(self) -> None:
        sample = (
            "sk-1234567890abcdefghijklmnop "
            "yk_1234567890abcdef "
            "ghp_123456789012345678901234 "
            "AIzaSyA12345678901234567890 "
            "Bearer my_super_secret_token_xyz\n"
            'export CUSTOM_SERVICE_VAR="quoted_secret_123"\n'
            "OPENAI_API_KEY = supersecretvalue123\n"
        )
        redacted, report = security_policy.redact_secrets_with_report(sample)
        self.assertTrue(report["secret_blocked"])
        self.assertGreaterEqual(report["redacted_count"], 6)
        for leaked in (
            "sk-1234567890",
            "yk_1234567890",
            "ghp_1234567890",
            "AIzaSyA1234567890",
            "my_super_secret_token_xyz",
            "quoted_secret_123",
            "supersecretvalue123",
        ):
            self.assertNotIn(leaked, redacted)
            self.assertNotIn(leaked, json.dumps(report))

    def test_nested_state_sanitization_and_handoff(self) -> None:
        nested = {
            "state": "LISTENING",
            "meta": {"nested_key": "sk-1234567890abcdefghijklmnop"},
            "items": ["safe", "ghp_123456789012345678901234"],
        }
        cleaned, report = security_policy.sanitize_value(nested)
        self.assertTrue(report["secret_blocked"])
        self.assertNotIn("sk-1234567890", cleaned["meta"]["nested_key"])
        self.assertNotIn("ghp_1234567890", cleaned["items"][1])

        hres = context_store.handoff_write_for_codex(
            "feat/sk-1234567890abcdefghijklmnop",
            "Summary with yk_1234567890abcdef",
        )
        self.assertTrue(hres["ok"])
        self.assertEqual(hres.get("warning_code"), "SECRET_BLOCKED")
        handoff_text = (Path(self._tmp.name) / "handoffs" / "HANDOFF.md").read_text(encoding="utf-8")
        self.assertNotIn("sk-1234567890", handoff_text)
        self.assertNotIn("yk_1234567890", handoff_text)

    # GROUP C — Clipboard
    def test_clipboard_boundaries_and_read_cap(self) -> None:
        exact = "A" * context_store.MAX_CLIPBOARD_BYTES
        ok_exact = context_store.ws_clipboard_set(exact)
        self.assertTrue(ok_exact["ok"])
        self.assertEqual(ok_exact["bytes"], context_store.MAX_CLIPBOARD_BYTES)

        too_big = context_store.ws_clipboard_set("B" * (context_store.MAX_CLIPBOARD_BYTES + 1))
        self.assertFalse(too_big["ok"])
        self.assertEqual(too_big["error"], "CLIPBOARD_TOO_LARGE")
        self.assertEqual(context_store.ws_clipboard_get()["text"], exact)

        clip_path = context_store.get_clipboard_path()
        clip_path.write_text("C" * (context_store.MAX_CLIPBOARD_BYTES + 5), encoding="utf-8")
        read_big = context_store.ws_clipboard_get()
        self.assertFalse(read_big["ok"])
        self.assertEqual(read_big["error"], "CLIPBOARD_TOO_LARGE")

    # GROUP D — Memory compatibility
    def test_compatibility_wrappers_and_detect_project(self) -> None:
        self.assertEqual(context_store.detect_project_from_title("Skydive Mode — Editor"), "SkydiveLocal")
        self.assertIsNone(context_store.detect_project_from_title("Unrelated Notepad"))

        upd = context_store.update_active_context(
            summary="Checkpoint",
            next_steps=["Verify HUD"],
            status="verifying",
            active_task="Skydive Mode Gate Check",
            blockers=["F: pending"],
        )
        self.assertTrue(upd["ok"])
        ctx = context_store.read_active_context()
        self.assertTrue(ctx["ok"])
        self.assertEqual(ctx["task_queue"]["active_task"], "Skydive Mode Gate Check")
        self.assertIn("Verify HUD", ctx["task_queue"]["next_steps"])
        self.assertIn("F: pending", ctx["task_queue"]["blockers"])

    def test_memory_compact_preserves_pinned_and_rescrubs(self) -> None:
        context_store.memory_append("short_term", "[PINNED] Keep zero local LLMs")
        for i in range(6):
            context_store.memory_append("short_term", f"ephemeral {i}")
        comp = context_store.memory_compact(max_entries=2)
        self.assertTrue(comp["ok"])
        content = context_store.memory_read("short_term")["content"]
        self.assertIn("[PINNED] Keep zero local LLMs", content)
        self.assertIn("ephemeral 5", content)
        self.assertNotIn("ephemeral 0", content)

    # GROUP E — Loop enforcement
    def test_shared_trusted_slice_cap_and_missing_counter_fail_closed(self) -> None:
        bg_workers.provision_slice("slice-01")
        for expected in (1, 2, 3):
            res = bg_workers.record_and_check_cycle(f"caller-supplied-{expected}")
            self.assertTrue(res["ok"])
            self.assertEqual(res["cycle"], expected)

        fourth = bg_workers.record_and_check_cycle("fresh-bypass-attempt")
        self.assertFalse(fourth["ok"])
        self.assertEqual(fourth["error"], "ESCALATE_TO_AVI")
        self.assertEqual(fourth["message"], "Hey Avi, I need your opinion on this.")

        bg_workers.get_cycles_file().unlink()
        missing = bg_workers.record_and_check_cycle()
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["error"], "CYCLE_STATE_MISSING")

    def test_corrupt_counter_fails_closed(self) -> None:
        cycles_path = bg_workers.get_cycles_file()
        bg_workers.provision_slice("slice-01")
        cycles_path.write_text('["not-a-dict"]', encoding="utf-8")
        corrupt = bg_workers.record_and_check_cycle()
        self.assertFalse(corrupt["ok"])
        self.assertEqual(corrupt["error"], "CYCLE_STATE_CORRUPT")

    # GROUP F — Delegation safety
    def test_opencode_http_and_cli_block_secrets_without_egress(self) -> None:
        os.environ["OPENCODE_API_KEY"] = "synthetic_key"
        with mock.patch("urllib.request.build_opener") as mock_opener:
            res = bg_workers.opencode_delegate("Refactor sk-1234567890abcdefghijklmnop")
            self.assertFalse(res["ok"])
            self.assertEqual(res["error_code"], "SECRET_BLOCKED")
            mock_opener.assert_not_called()

        with mock.patch("subprocess.Popen") as mock_popen:
            cli_res = bg_workers.dispatch_background_task(
                "opencode", self._tmp.name, "Edit with ghp_123456789012345678901234"
            )
            self.assertFalse(cli_res["ok"])
            self.assertEqual(cli_res["error"], "CLI_ROUTE_DISABLED")
            mock_popen.assert_not_called()

    def test_opencode_rejects_disallowed_host_and_non_https(self) -> None:
        bg_workers.provision_slice("slice-01")
        os.environ["OPENCODE_API_KEY"] = "synthetic_key"
        with mock.patch("urllib.request.build_opener") as mock_opener:
            os.environ["OPENCODE_API_URL"] = "http://api.deepseek.com/chat/completions"
            r_http = bg_workers.opencode_delegate("Write docstring")
            self.assertFalse(r_http["ok"])
            self.assertEqual(r_http["error"], "INVALID_OPENCODE_URL")

            os.environ["OPENCODE_API_URL"] = "https://evil.example.com/chat/completions"
            r_host = bg_workers.opencode_delegate("Write docstring")
            self.assertFalse(r_host["ok"])
            self.assertEqual(r_host["error"], "DISALLOWED_OPENCODE_HOST")
            mock_opener.assert_not_called()


    def test_http_and_background_dispatch_share_cycle_budget(self) -> None:
        bg_workers.provision_slice("slice-01")
        os.environ["OPENCODE_API_KEY"] = "synthetic_key"
        with (
            mock.patch("urllib.request.build_opener") as opener,
            mock.patch.object(bg_workers, "_find_worker_exe", return_value="mock-codex"),
            mock.patch.object(bg_workers, "_run_git") as git,
            mock.patch("subprocess.Popen") as launch,
        ):
            opener.return_value.open.return_value.__enter__.return_value.read.return_value = b"{}"
            git.return_value.returncode = 1
            git.return_value.stderr = "synthetic worktree failure"
            self.assertTrue(bg_workers.opencode_delegate("First review")["ok"])
            self.assertEqual(
                bg_workers.dispatch_background_task("codex", self._tmp.name, "Build")["error"],
                "WORKTREE_CREATE_FAILED",
            )
            self.assertTrue(bg_workers.opencode_delegate("Second review")["ok"])
            refusal = bg_workers.dispatch_background_task("codex", self._tmp.name, "Another build")
            self.assertEqual(refusal["error"], "ESCALATE_TO_AVI")
            self.assertEqual(refusal["cycle"], 4)
            self.assertEqual(opener.call_count, 2)
            git.assert_called_once()
            launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
