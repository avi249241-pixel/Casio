# Launch from Windows

Double click **Open demo.cmd** to try synthetic data. **Open usb.cmd** reads the Casio inbox on F: and stores separate labels under F:/Casio/review. **Open fallback.cmd** reads the local fallback only. It uses a separate database, as does demo, under %LOCALAPPDATA%/Casio/review. Each launcher opens an available loopback port. Keep the console open. Press Ctrl+C to stop.

Review labels belong to this companion. They never approve, execute or clear Casio commands. Anyone on the same machine who can reach the local server may see transcripts while it runs. Use only on a trusted machine. If identical entries are removed or reordered, occurrence-based labels may shift. Configure a fresh database when replacing the inbox with unrelated data.

# Casio Inbox Companion (`inbox_ui`)

A standalone, zero-dependency local web companion for reviewing **Casio for Windows** `voice_inbox.jsonl` files safely using Python 3.13 standard library only.

## Safety guarantees

- **Strictly read-only inbox access**: `voice_inbox.jsonl` is only ever opened in binary read mode (`"rb"`). Commands are never modified, consumed, truncated, or executed.
- **No external dependencies or assets**: inline HTML, CSS, JavaScript, and SVG icon. No external network calls, installs, microphone access, or desktop interaction.
- **Loopback only**: binds exclusively to `127.0.0.1`.
- **Host & cross-origin write protection**:
  - Enforces exact `Host` header (`127.0.0.1:<port>` or `localhost:<port>`).
  - Enforces `Origin`, `Referer`, and `Sec-Fetch-Site` checks on API requests (blocks `null` and cross-origin requests).
  - Requires `Content-Type: application/json` and per-server `X-CSRF-Token` (embedded in the served HTML `<meta name="csrf-token">`) on `POST /api/review`.
  - No CORS `Access-Control-Allow-Origin` headers are sent; non-GET/HEAD/POST methods return `405`.
  - Strict nonce-based Content Security Policy, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **No arbitrary file serving**: only `/`, `/index.html`, `/api/inbox`, and `POST /api/review` are routed. All other paths return `404`.
- **Safe text rendering**: untrusted command text, status strings, and malformed JSONL snippets are rendered exclusively via DOM text nodes (`textContent`), never `innerHTML`. Control and bidirectional override characters are escaped visually.

## Usage

### Demo mode (synthetic bundled data)

```powershell
python inbox_ui/app.py --demo --port 8791
```

Reads `inbox_ui/demo_inbox.jsonl` (read-only) and persists review state in `inbox_ui/demo_state.sqlite3` (override with `--db PATH`).

### Explicit inbox file mode

```powershell
python inbox_ui/app.py --inbox PATH\to\voice_inbox.jsonl --db PATH\to\state.sqlite3 --port 8791
```

Either `--demo` or `--inbox` is required (mutually exclusive). `--db` is required with `--inbox`, and must resolve to a different file than `--inbox`.

Open `http://127.0.0.1:8791/` in your browser.

## Input format & identity model

Reads UTF-8 JSONL lines of the form:

```json
{"ts": 1798136705, "command": "log idea: export weekly inbox digest", "status": "pending"}
```

- Handles blank lines, optional UTF-8 BOM on line 1, invalid UTF-8 bytes, malformed JSON, non-object JSON, non-standard JSON constants (`NaN`/`Infinity`), missing fields, non-string values, out-of-range timestamps, exact duplicates, and appended lines.
- Each valid record receives a deterministic 32-hex-character identity computed from `SHA-256("casio-inbox-v1\0" + canonical(ts, command, status) + "\0" + zero_based_occurrence)`.
  - Duplicate lines get distinct identities (`occurrence` 0, 1, 2, …) so marking one duplicate reviewed leaves other copies pending.
  - Appending new lines (including new duplicates) preserves all existing identities.
- Malformed/unparseable lines are surfaced in the **Issues** view with line number, reason, and safely escaped snippet, without affecting valid records.
- Review state is stored only as `(item_id, reviewed_at)` in the local SQLite database, surviving server restarts.

## Keyboard shortcuts

| Key | Action |
| --- | --- |
| `/` | Focus search |
| `r` | Refresh from inbox file |
| `1` / `2` / `3` / `4` | Switch filter (`All` / `Pending` / `Reviewed` / `Issues`) |
| `j` / `↓`, `k` / `↑` | Move selection |
| `Enter` / `Space` | Mark reviewed / undo on selected entry |
| `z` | Undo last review action |
| `Esc` | Clear search / close modal / clear selection |
| `?` | Open keyboard shortcuts help |

## API

- `GET /api/inbox?filter=all|pending|reviewed|issues&q=...&sort=newest|oldest|file`
- `POST /api/review` with JSON body `{"id": "<32-hex>", "reviewed": true|false}`, headers `Content-Type: application/json` and `X-CSRF-Token: <token>`.

## Tests

Run the stdlib `unittest` suite against synthetic temporary data inside `inbox_ui`:

```powershell
python -m unittest discover -s inbox_ui -p "test*.py" -v
```

Optional browser regression check with Playwright and Chromium installed on Windows — run python -B inbox_ui/browser_smoke.py against synthetic data. The app itself has no external dependencies.
