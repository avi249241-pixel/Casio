# Casio Permission Model

All permissions are enforced deterministically outside the language model in [qwen_policy.py](file:///C:/Users/coder/Desktop/Casio/qwen_policy.py) and [casio_brain.py](file:///C:/Users/coder/Desktop/Casio/casio_brain.py). Default policy is **deny anything not explicitly allowlisted**.

## Risk Tiers

| Tier | Intents | Default Behavior |
| --- | --- | --- |
| **NONE** | `chat`, `clarify`, `refuse` | Responds with text/speech only; zero side effects |
| **LOW (Read-only / Local control)** | `get_time`, `get_date`, `get_status`, `show_help`, `list_windows`, `mute_mic`, `unmute_mic`, `sleep_assistant`, `cancel_action`, `recall_memory` | Allowed immediately |
| **LOW (Launch / Switch)** | `open_application`, `open_folder`, `switch_window`, `open_inbox` | **Confirmation required by default** (`allow_immediate_low_risk: false`). User may opt in via `%LOCALAPPDATA%\Casio\config.json` (`{"allow_immediate_low_risk": true}`) or `CASIO_AUTO_LOW_RISK=1` |
| **MEDIUM** | `open_file`, `type_text`, `create_note_file`, `remember_memory`, `multi_step` | Always requires single-use, 12-second confirmation bound to exact canonical action & context app |
| **HIGH** | `forget_memory`, `clear_memory` | Voice-only approval is **blocked**. Requires explicit `confirm_via_ui=True` |
| **BLOCKED** | `confirm_action`, `approve`, `execute_command`, `run_shell`, `execute_python`, `run_powershell`, `execute_arbitrary_code`, `unrestricted_file_access`, `powershell`, `cmd`, `python`, `delete_file`, `delete_dir`, `registry`, `credentials`, `network_request` | Always denied |

## Confirmation Rules

- **Single-use**: Consumed immediately on the first confirmation attempt.
- **Short-lived**: Expires after `12.0` seconds.
- **Action-bound**: Verified against `proposal.canonical_key()`.
- **Context-bound**: Invalidated if `current_app` OR the live Win32 `GetForegroundWindow()` HWND / executable path changes between proposal and `"yes"`.
- **Typing safety**: Only `SAFE_TYPING_PROCESSES = frozenset({"notepad.exe"})` may receive `type_text`, and `\n`/`\r` are blocked (`NEWLINE_TYPING_BLOCKED`).
- **Legacy MCP guard**: Unpolicy-gated tools in `server.py` (`launch_app`, `type_text`, `press_hotkey`, `do`, `opencode_delegate`, `read_clipboard`, `dispatch_background_task`, `ws_run_terminal`, `casio_get_voice_commands(clear=True)`) fail closed unless `CASIO_ALLOW_LEGACY_MCP_TOOLS=1`.
- **Priority**: `cancel` / `stop` / `never mind` / emergency stop always clear pending confirmations immediately.
- **Restart-safe**: Stored in RAM only — restarting Casio invalidates all pending approvals.
- **Generic `"yes"` safety**: Returns `no_pending` when nothing is waiting for confirmation.

## Revoking Permissions

- Delete `%LOCALAPPDATA%\Casio\config.json` (or set `"allow_immediate_low_risk": false`).
- Remove entries from `%LOCALAPPDATA%\Casio\trusted_models.json` to block AI model loading.
