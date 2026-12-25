"""Stdlib unittest suite for inbox_ui/app.py using synthetic data only."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

INBOX_UI_DIR = Path(__file__).resolve().parent
if str(INBOX_UI_DIR) not in sys.path:
    sys.path.insert(0, str(INBOX_UI_DIR))

import app  # noqa: E402


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_csrf_token(html_text: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html_text)
    if not match:
        raise AssertionError("Missing csrf-token meta tag in rendered HTML")
    return match.group(1)


class CliValidationTests(unittest.TestCase):
    def test_requires_demo_or_inbox(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            app.parse_args([])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_demo_and_inbox_mutually_exclusive(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            app.parse_args(["--demo", "--inbox", "a.jsonl", "--db", "b.sqlite3"])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_inbox_requires_db(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            app.parse_args(["--inbox", "a.jsonl", "--port", "8791"])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_inbox_and_db_must_differ(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            same = str(Path(tmp) / "same.file")
            with self.assertRaises(SystemExit) as ctx:
                app.parse_args(["--inbox", same, "--db", same, "--port", "0"])
            self.assertNotEqual(ctx.exception.code, 0)

    def test_invalid_port_rejected(self) -> None:
        with self.assertRaises(SystemExit):
            app.parse_args(["--demo", "--port", "70000"])
        with self.assertRaises(SystemExit):
            app.parse_args(["--demo", "--port", "-1"])

    def test_demo_mode_defaults(self) -> None:
        args = app.parse_args(["--demo", "--port", "8791"])
        self.assertEqual(args.mode, "demo")
        self.assertEqual(args.port, 8791)
        self.assertEqual(args.inbox_path, app.DEMO_INBOX_PATH.resolve())
        self.assertEqual(args.db_path, app.DEFAULT_DEMO_DB_PATH.resolve())

    def test_inbox_mode_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp) / "voice_inbox.jsonl"
            db = Path(tmp) / "state.sqlite3"
            args = app.parse_args(["--inbox", str(inbox), "--db", str(db), "--port", "0"])
            self.assertEqual(args.mode, "inbox")
            self.assertEqual(args.port, 0)
            self.assertEqual(args.inbox_path, inbox.resolve())
            self.assertEqual(args.db_path, db.resolve())


class ParserTests(unittest.TestCase):
    def test_demo_inbox_parses_cleanly_with_expected_features(self) -> None:
        result = app.read_inbox_file(app.DEMO_INBOX_PATH)
        self.assertTrue(result.ok)
        self.assertGreaterEqual(len(result.items), 10)
        self.assertGreaterEqual(result.duplicate_records, 1)
        self.assertGreaterEqual(len(result.issues), 2)
        ids = [item["id"] for item in result.items]
        self.assertEqual(len(ids), len(set(ids)), "All demo item IDs must be distinct")

    def test_handles_malformed_utf8_json_missing_and_constants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp) / "voice_inbox.jsonl"
            lines = [
                b'\xef\xbb\xbf{"ts": 1798130000, "command": "alpha", "status": "pending"}\n',
                b"\n",
                b'   \r\n',
                b"\xff\xfeinvalid utf8\n",
                b'{"ts": 1798130001, "command": "unterminated\n',
                b'[1, 2, 3]\n',
                b'{"unexpected": true}\n',
                b'{"ts": NaN, "command": "nan ts", "status": "pending"}\n',
                b'{"ts": 1798130002, "status": "pending"}\n',
                b'{"ts": true, "command": "   ", "status": 42}\n',
                b'{"ts": 1798130003, "command": "hi\\u0000\\u202e<script>alert(1)</script>"}\n',
            ]
            inbox.write_bytes(b"".join(lines))

            result = app.read_inbox_file(inbox)
            self.assertTrue(result.ok)
            self.assertEqual(len(result.issues), 5)
            reasons = [iss["reason"] for iss in result.issues]
            self.assertIn("invalid_utf8", reasons)
            self.assertIn("malformed_json", reasons)
            self.assertIn("not_object", reasons)
            self.assertIn("missing_fields", reasons)

            self.assertEqual(len(result.items), 4)
            self.assertEqual(result.items[0]["command"], "alpha")
            self.assertEqual(result.items[0]["warnings"], [])
            self.assertIn("missing_command", result.items[1]["warnings"])
            self.assertIn("invalid_ts", result.items[2]["warnings"])
            self.assertIn("empty_command", result.items[2]["warnings"])
            self.assertIn("invalid_status", result.items[2]["warnings"])
            self.assertIn("missing_status", result.items[3]["warnings"])
            self.assertIn("special_chars", result.items[3]["warnings"])
            self.assertIn("\\x00", result.items[3]["command"])
            self.assertIn("\\u202e", result.items[3]["command"])

    def test_duplicate_and_append_identity_stability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp) / "voice_inbox.jsonl"
            dup_line = '{"ts": 1798131000, "command": "same command", "status": "pending"}\n'
            other_line = '{"ts": 1798131005, "command": "other command", "status": "pending"}\n'
            inbox.write_text(dup_line + dup_line + other_line, encoding="utf-8")

            first = app.read_inbox_file(inbox)
            self.assertEqual(len(first.items), 3)
            id_a, id_b, id_c = (i["id"] for i in first.items)
            self.assertEqual(len({id_a, id_b, id_c}), 3)
            self.assertEqual(first.items[0]["duplicate_count"], 2)
            self.assertEqual(first.items[0]["occurrence"], 1)
            self.assertEqual(first.items[1]["occurrence"], 2)
            self.assertEqual(first.duplicate_records, 1)

            with inbox.open("a", encoding="utf-8") as fh:
                fh.write(dup_line)
                fh.write('{"ts": 1798131010, "command": "appended", "status": "pending"}\n')

            second = app.read_inbox_file(inbox)
            self.assertEqual(len(second.items), 5)
            self.assertEqual([i["id"] for i in second.items[:3]], [id_a, id_b, id_c])
            self.assertEqual(len({i["id"] for i in second.items}), 5)
            self.assertEqual(second.items[3]["occurrence"], 3)
            self.assertEqual(second.items[3]["duplicate_count"], 3)
            self.assertEqual(second.duplicate_records, 2)

    def test_missing_and_directory_inbox_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist.jsonl"
            res_missing = app.read_inbox_file(missing)
            self.assertFalse(res_missing.ok)
            self.assertEqual(res_missing.error, "inbox_missing")

            res_dir = app.read_inbox_file(Path(tmp))
            self.assertFalse(res_dir.ok)
            self.assertEqual(res_dir.error, "inbox_not_file")

    def test_400_digit_ts_and_lone_surrogate_preserve_neighbors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp) / "voice_inbox.jsonl"
            huge_ts = "9" * 400
            lines = [
                '{"ts": 1798134000, "command": "before good", "status": "pending"}\n',
                f'{{"ts": {huge_ts}, "command": "huge ts", "status": "pending"}}\n',
                '{"ts": 1798134001, "command": "bad \\ud800 surrogate", "status": "pending"}\n',
                '{"ts": 1798134002, "command": "ok cmd", "status": "\\udc00"}\n',
                '{"ts": 1798134003, "command": "after good", "status": "pending"}\n',
            ]
            inbox.write_text("".join(lines), encoding="utf-8")

            result = app.read_inbox_file(inbox)
            self.assertTrue(result.ok)

            # Good neighbors and out-of-range integer timestamp survive without aborting.
            commands = [item["command"] for item in result.items]
            self.assertEqual(commands, ["before good", "huge ts", "after good"])
            self.assertIsNone(result.items[1]["ts"])
            self.assertIsNone(result.items[1]["ts_iso"])
            self.assertIn("invalid_ts", result.items[1]["warnings"])

            # Lone surrogate records cannot be UTF-8 encoded and must be reported as issues.
            self.assertEqual(len(result.issues), 2)
            self.assertEqual([iss["line"] for iss in result.issues], [3, 4])
            self.assertEqual([iss["reason"] for iss in result.issues], ["invalid_unicode", "invalid_unicode"])
            self.assertIn("\\ud800", result.issues[0]["snippet"])
            self.assertIn("\\udc00", result.issues[1]["snippet"])

            # Entire result remains strictly UTF-8 JSON serializable.
            encoded = json.dumps(
                {"items": result.items, "issues": result.issues},
                ensure_ascii=False,
            ).encode("utf-8")
            self.assertIn(b"before good", encoded)
            self.assertIn(b"after good", encoded)


class ServerIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.inbox_path = self.tmp_path / "voice_inbox.jsonl"
        self.db_path = self.tmp_path / "reviews.sqlite3"
        self.inbox_path.write_text(
            "\n".join(
                [
                    '{"ts": 1798132000, "command": "repeat me", "status": "pending"}',
                    '{"ts": 1798132000, "command": "repeat me", "status": "pending"}',
                    '{"ts": 1798132100, "command": "test <script>alert(1)</script> escape", "status": "pending"}',
                    '{"ts": 1798132200, "command": "broken json',
                    '{"ts": 1798132300, "command": "check calendar", "status": "pending"}',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        self.initial_hash = _sha256_file(self.inbox_path)
        self._start_server()

    def tearDown(self) -> None:
        self._stop_server()
        self._tmp.cleanup()

    def _start_server(self) -> None:
        self.server = app.create_server(
            inbox_path=self.inbox_path,
            db_path=self.db_path,
            port=0,
            mode="inbox",
        )
        self.port = self.server.bound_port
        self.host = f"127.0.0.1:{self.port}"
        self.origin = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _stop_server(self) -> None:
        if getattr(self, "server", None) is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server.store.close()
            self.server = None
        if getattr(self, "thread", None) is not None:
            self.thread.join(timeout=2)
            self.thread = None

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            req_headers = {"Host": self.host}
            if headers:
                req_headers.update(headers)
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def _get_csrf(self) -> str:
        status, headers, data = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("content-type", ""))
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertNotIn("access-control-allow-origin", headers)
        csp = headers.get("content-security-policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'nonce-", csp)
        return _extract_csrf_token(data.decode("utf-8"))

    def test_binds_loopback_only(self) -> None:
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_no_arbitrary_file_serving(self) -> None:
        for path in [
            "/app.py",
            "/../app.py",
            "/demo_inbox.jsonl",
            "/%2e%2e/app.py",
            "/voice_inbox.jsonl",
            "/api/unknown",
        ]:
            status, _, _ = self._request("GET", path)
            self.assertEqual(status, 404, f"Expected 404 for {path}")

    def test_host_and_cross_origin_protections(self) -> None:
        token = self._get_csrf()
        status, _, body = self._request("GET", "/api/inbox")
        self.assertEqual(status, 200)
        first_id = json.loads(body)["items"][0]["id"]
        payload = json.dumps({"id": first_id, "reviewed": True})

        # Bad Host header on GET and POST
        status, _, _ = self._request("GET", "/", headers={"Host": f"evil.example:{self.port}"})
        self.assertEqual(status, 403)
        status, _, _ = self._request(
            "POST",
            "/api/review",
            body=payload,
            headers={
                "Host": f"127.0.0.1:{self.port + 1}",
                "Content-Type": "application/json",
                "X-CSRF-Token": token,
            },
        )
        self.assertEqual(status, 403)

        # Cross-origin Origin headers
        for bad_origin in ["https://evil.example", "http://127.0.0.1:9999", "null"]:
            status, _, _ = self._request(
                "POST",
                "/api/review",
                body=payload,
                headers={
                    "Origin": bad_origin,
                    "Content-Type": "application/json",
                    "X-CSRF-Token": token,
                },
            )
            self.assertEqual(status, 403, f"Expected 403 for Origin={bad_origin}")

        # Cross-site Sec-Fetch-Site
        status, _, _ = self._request(
            "POST",
            "/api/review",
            body=payload,
            headers={
                "Sec-Fetch-Site": "cross-site",
                "Content-Type": "application/json",
                "X-CSRF-Token": token,
            },
        )
        self.assertEqual(status, 403)
        status, _, _ = self._request("GET", "/api/inbox", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)

        # Cross-origin Referer
        status, _, _ = self._request(
            "POST",
            "/api/review",
            body=payload,
            headers={
                "Referer": "https://evil.example/page",
                "Content-Type": "application/json",
                "X-CSRF-Token": token,
            },
        )
        self.assertEqual(status, 403)

        # Wrong Content-Type
        status, _, _ = self._request(
            "POST",
            "/api/review",
            body=payload,
            headers={
                "Origin": self.origin,
                "Content-Type": "text/plain",
                "X-CSRF-Token": token,
            },
        )
        self.assertEqual(status, 415)

        # Missing / wrong CSRF token
        status, _, _ = self._request(
            "POST",
            "/api/review",
            body=payload,
            headers={"Origin": self.origin, "Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)
        status, _, _ = self._request(
            "POST",
            "/api/review",
            body=payload,
            headers={
                "Origin": self.origin,
                "Content-Type": "application/json",
                "X-CSRF-Token": "wrong-token",
            },
        )
        self.assertEqual(status, 403)

        # Disallowed HTTP methods
        for method in ("PUT", "PATCH", "DELETE", "OPTIONS"):
            status, headers, _ = self._request(method, "/api/review")
            self.assertEqual(status, 405)
            self.assertNotIn("access-control-allow-origin", headers)

        # Oversized body rejected
        big = json.dumps({"id": first_id, "reviewed": True, "pad": "x" * (app.MAX_BODY_BYTES + 100)})
        status, _, _ = self._request(
            "POST",
            "/api/review",
            body=big,
            headers={
                "Origin": self.origin,
                "Content-Type": "application/json",
                "X-CSRF-Token": token,
            },
        )
        self.assertEqual(status, 413)

        # Source inbox remains untouched
        self.assertEqual(_sha256_file(self.inbox_path), self.initial_hash)

    def test_review_undo_duplicates_appends_and_restart_persistence(self) -> None:
        token = self._get_csrf()

        # Check initial payload
        status, _, body = self._request("GET", "/api/inbox?sort=file")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["counts"]["total"], 4)
        self.assertEqual(data["counts"]["pending"], 4)
        self.assertEqual(data["counts"]["reviewed"], 0)
        self.assertEqual(data["counts"]["issues"], 1)
        self.assertEqual(data["counts"]["duplicates"], 1)

        dup1, dup2, xss_item, cal_item = data["items"]
        self.assertNotEqual(dup1["id"], dup2["id"])
        self.assertIn("<script>alert(1)</script>", xss_item["command"])

        # Mark ONLY first duplicate reviewed
        status, _, body = self._request(
            "POST",
            "/api/review",
            body=json.dumps({"id": dup1["id"], "reviewed": True}),
            headers={
                "Origin": self.origin,
                "Content-Type": "application/json",
                "X-CSRF-Token": token,
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.assertEqual(status, 200)
        resp_data = json.loads(body)
        self.assertTrue(resp_data["reviewed"])
        self.assertEqual(resp_data["counts"]["reviewed"], 1)
        self.assertEqual(resp_data["counts"]["pending"], 3)

        # Search and filter
        status, _, body = self._request("GET", "/api/inbox?filter=reviewed")
        rev_items = json.loads(body)["items"]
        self.assertEqual([i["id"] for i in rev_items], [dup1["id"]])

        status, _, body = self._request("GET", "/api/inbox?filter=pending&q=repeat")
        pend_dups = json.loads(body)["items"]
        self.assertEqual([i["id"] for i in pend_dups], [dup2["id"]])

        status, _, body = self._request("GET", "/api/inbox?filter=issues")
        self.assertEqual(len(json.loads(body)["issues"]), 1)

        # Append a new record (and another duplicate!) without touching earlier records
        with self.inbox_path.open("a", encoding="utf-8") as fh:
            fh.write('{"ts": 1798132000, "command": "repeat me", "status": "pending"}\n')
            fh.write('{"ts": 1798132400, "command": "brand new voice note", "status": "pending"}\n')
        hash_after_append = _sha256_file(self.inbox_path)

        # Full server restart against same SQLite DB
        self._stop_server()
        self._start_server()
        token2 = self._get_csrf()

        status, _, body = self._request("GET", "/api/inbox?sort=file")
        after = json.loads(body)
        self.assertEqual(after["counts"]["total"], 6)
        self.assertEqual(after["counts"]["reviewed"], 1)
        self.assertEqual(after["counts"]["pending"], 5)
        self.assertTrue(after["items"][0]["reviewed"])
        self.assertEqual(after["items"][0]["id"], dup1["id"])
        self.assertFalse(after["items"][1]["reviewed"])
        self.assertFalse(after["items"][4]["reviewed"])
        self.assertEqual(after["items"][5]["command"], "brand new voice note")

        # Undo review and verify persistence across another restart
        status, _, body = self._request(
            "POST",
            "/api/review",
            body=json.dumps({"id": dup1["id"], "reviewed": False}),
            headers={
                "Origin": self.origin,
                "Content-Type": "application/json",
                "X-CSRF-Token": token2,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["counts"]["reviewed"], 0)

        self._stop_server()
        self._start_server()
        status, _, body = self._request("GET", "/api/inbox")
        final = json.loads(body)
        self.assertEqual(final["counts"]["reviewed"], 0)
        self.assertEqual(final["counts"]["pending"], 6)

        # Verify inbox file was never modified by the companion
        self.assertEqual(_sha256_file(self.inbox_path), hash_after_append)

    def test_rejects_unknown_id_and_non_bool_reviewed(self) -> None:
        token = self._get_csrf()
        hdrs = {
            "Origin": self.origin,
            "Content-Type": "application/json",
            "X-CSRF-Token": token,
        }
        status, _, _ = self._request(
            "POST", "/api/review", body=json.dumps({"id": "0" * 32, "reviewed": True}), headers=hdrs
        )
        self.assertEqual(status, 404)

        status, _, _ = self._request(
            "POST", "/api/review", body=json.dumps({"id": "not-hex", "reviewed": True}), headers=hdrs
        )
        self.assertEqual(status, 400)

        status, _, _ = self._request(
            "POST", "/api/review", body=json.dumps({"id": "0" * 32, "reviewed": 1}), headers=hdrs
        )
        self.assertEqual(status, 400)

    def test_missing_inbox_recovers_on_refresh(self) -> None:
        self.inbox_path.unlink()
        status, _, body = self._request("GET", "/api/inbox")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "inbox_missing")

        self.inbox_path.write_text(
            '{"ts": 1798133000, "command": "back online", "status": "pending"}\n',
            encoding="utf-8",
        )
        status, _, body = self._request("GET", "/api/inbox")
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(data["counts"]["total"], 1)
        self.assertEqual(data["items"][0]["command"], "back online")

    def test_html_contains_no_innerhtml_or_external_urls(self) -> None:
        status, _, data = self._request("GET", "/")
        self.assertEqual(status, 200)
        text = data.decode("utf-8")
        self.assertNotIn("innerHTML", text)
        self.assertNotIn("outerHTML", text)
        self.assertNotIn("document.write", text)
        self.assertNotIn("https://", text)
        without_svg_ns = text.replace("http://www.w3.org/2000/svg", "")
        self.assertNotIn("http://", without_svg_ns)

    def test_api_serializes_400_digit_ts_and_lone_surrogate_neighbors(self) -> None:
        huge_ts = "9" * 400
        self.inbox_path.write_text(
            "\n".join(
                [
                    '{"ts": 1798135000, "command": "neighbor before", "status": "pending"}',
                    f'{{"ts": {huge_ts}, "command": "huge ts row", "status": "pending"}}',
                    '{"ts": 1798135001, "command": "lone \\ud800 cmd", "status": "pending"}',
                    '{"ts": 1798135002, "command": "neighbor after", "status": "pending"}',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        status, headers, body = self._request("GET", "/api/inbox?sort=file")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("content-type", ""))
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["ok"])
        self.assertEqual(
            [item["command"] for item in data["items"]],
            ["neighbor before", "huge ts row", "neighbor after"],
        )
        self.assertIsNone(data["items"][1]["ts"])
        self.assertIn("invalid_ts", data["items"][1]["warnings"])
        self.assertEqual(data["counts"]["issues"], 1)
        self.assertEqual(data["issues"][0]["line"], 3)
        self.assertEqual(data["issues"][0]["reason"], "invalid_unicode")

    def test_frontend_cancels_stale_requests_and_debounces(self) -> None:
        status, _, data = self._request("GET", "/")
        self.assertEqual(status, 200)
        text = data.decode("utf-8")
        # Latest request must supersede in-flight GETs instead of dropping them.
        self.assertNotIn("if (state.loading) return;", text)
        self.assertIn("AbortController", text)
        self.assertIn("state.fetchSeq", text)
        self.assertIn("cancelPendingSearch", text)
        self.assertIn("flushPendingSearch", text)
        self.assertIn("state.mutationSeq", text)


if __name__ == "__main__":
    unittest.main()
