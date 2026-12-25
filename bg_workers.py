"""Asynchronous background worker pool for Skydive Mode v2.1.

Runs agy.exe -p, codex, or opencode asynchronously with CREATE_NO_WINDOW
inside isolated git worktree branches (orch-bg/<task_id>).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import security_policy


MAX_BUILD_REVIEW_CYCLES = 3
ESCALATE_MESSAGE = "Hey Avi, I need your opinion on this."
_CYCLE_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,63}$")


def get_runtime_dir() -> Path:
    return security_policy.get_casio_root() / ".runtime"


def get_cycles_file() -> Path:
    return get_runtime_dir() / "loop_cycles.json"


def _ensure_dirs() -> Path:
    rt = get_runtime_dir()
    rt.mkdir(parents=True, exist_ok=True)
    (rt / "worktrees").mkdir(parents=True, exist_ok=True)
    (rt / "bg_logs").mkdir(parents=True, exist_ok=True)
    return rt

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_LOCK = threading.Lock()
_PROCS: dict[str, subprocess.Popen[Any]] = {}

SUPPORTED_WORKERS = ("agy", "codex", "opencode")

ALLOWED_OPENCODE_HOSTS = frozenset({"api.deepseek.com"})
ALLOWED_OPENCODE_PATHS = frozenset({"/chat/completions", "/v1/chat/completions"})


def get_provision_marker_file() -> Path:
    return get_runtime_dir() / "cycle_provisioned.json"


def get_trusted_slice_id() -> str:
    """Return one canonical, server-controlled slice identity shared across all delegation routes."""
    data = json.loads(get_provision_marker_file().read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("slice_id"), str):
        raise ValueError("Invalid provision marker")
    return _normalize_cycle_key(data["slice_id"])


def provision_slice(slice_id: str) -> dict[str, Any]:
    """Explicitly provision a new trusted slice and initialize its counter file."""
    key = _normalize_cycle_key(slice_id)
    cycles_path = get_cycles_file()
    marker_path = get_provision_marker_file()
    with _LOCK, _cross_process_lock(cycles_path.with_suffix(".lock")):
        if marker_path.exists() or cycles_path.exists():
            return {"ok": False, "error": "SLICE_STATE_ALREADY_EXISTS"}
        _save_cycles(cycles_path, {key: 0})
        tmp = marker_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({"slice_id": key}), encoding="utf-8")
        os.replace(tmp, marker_path)
    return {"ok": True, "slice_id": key, "cycles_path": str(cycles_path)}


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        from ctypes import wintypes
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            if ctypes.get_last_error() == 87:
                return False
            raise OSError("Cannot verify lock owner")
        try:
            code = wintypes.DWORD()
            if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
                raise OSError("Cannot verify lock owner")
            return code.value == STILL_ACTIVE
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _quiet_state(message: str, active_task: str | None = None) -> dict[str, Any]:
    """Write a sanitized HUD state update, returning status instead of swallowing errors."""
    from context_store import write_skydive_state

    try:
        write_skydive_state("LISTENING", last_message=message, active_task=active_task)
        return {"ok": True}
    except (OSError, ValueError, RuntimeError) as exc:
        return {"ok": False, "error": "STATE_WRITE_FAILED", "detail": security_policy.redact_secrets(str(exc))}


def _load_tasks() -> dict[str, dict[str, Any]]:
    if not (get_runtime_dir() / "bg_tasks.json").is_file():
        return {}
    data = json.loads((get_runtime_dir() / "bg_tasks.json").read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("TASKS_FILE_CORRUPT: expected JSON object")
    return data


def _save_tasks(tasks: dict[str, dict[str, Any]]) -> None:
    _ensure_dirs()
    tmp = (get_runtime_dir() / "bg_tasks.json").with_suffix(".json.tmp")
    tmp.write_text(json.dumps(tasks, indent=2), encoding="utf-8")
    tmp.replace((get_runtime_dir() / "bg_tasks.json"))


def _update_task(task_id: str, **fields: Any) -> dict[str, Any]:
    with _LOCK:
        tasks = _load_tasks()
        entry = tasks.get(task_id, {"task_id": task_id})
        entry.update(fields)
        entry["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        tasks[task_id] = entry
        _save_tasks(tasks)
        return dict(entry)


def _find_worker_exe(worker: str) -> str | None:
    w = worker.strip().lower()
    if w == "agy":
        found = shutil.which("agy")
        if found:
            return found
        candidate = Path.home() / ".gemini" / "bin" / "agy.exe"
        return str(candidate) if candidate.is_file() else None
    if w in ("codex", "opencode"):
        return shutil.which(w)
    return None


def _build_command(worker: str, exe: str, prompt: str) -> list[str]:
    w = worker.strip().lower()
    if w == "agy":
        return [exe, "-p", prompt, "--output-format", "text", "--print-timeout", "180s"]
    if w == "codex":
        return [exe, "exec", prompt]
    if w == "opencode":
        return [exe, "run", prompt]
    return [exe, prompt]


def _run_git(repo_path: Path, args: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )


def _watch_process(task_id: str, proc: subprocess.Popen[Any], log_path: Path, worker: str) -> None:
    """Wait for the background process to exit and record completion quietly."""
    try:
        rc = proc.wait()
        status = "completed" if rc == 0 else "failed"
        _update_task(task_id, status=status, exit_code=rc)
        _quiet_state(f"bg:{worker} {task_id} {status} (rc={rc})", active_task=task_id)
    except Exception as exc:
        _update_task(task_id, status="failed", error=str(exc))
        _quiet_state(f"bg:{worker} {task_id} failed: {exc}", active_task=task_id)
    finally:
        with _LOCK:
            _PROCS.pop(task_id, None)
        try:
            with log_path.open("a", encoding="utf-8", errors="replace") as fh:
                fh.write(f"\n[skydive-bg] task={task_id} finished at {time.strftime('%Y-%m-%dT%H:%M:%S%z')}\n")
        except Exception:
            pass


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"REDIRECT_BLOCKED: refusing HTTP {code} redirect to protect Authorization header",
            headers,
            fp,
        )


def _validate_opencode_url(raw_url: str) -> dict[str, Any]:
    try:
        parsed = urllib.parse.urlparse(raw_url)
    except ValueError:
        return {"ok": False, "error": "INVALID_OPENCODE_URL", "detail": "Malformed URL."}
    if parsed.scheme.lower() != "https":
        return {"ok": False, "error": "INVALID_OPENCODE_URL", "detail": "Only https:// endpoints are allowed."}
    if parsed.username or parsed.password:
        return {"ok": False, "error": "INVALID_OPENCODE_URL", "detail": "Embedded credentials are blocked."}
    if parsed.port not in (None, 443):
        return {"ok": False, "error": "INVALID_OPENCODE_URL", "detail": "Non-standard ports are blocked."}
    if parsed.query or parsed.fragment:
        return {"ok": False, "error": "INVALID_OPENCODE_URL", "detail": "Query strings and fragments are blocked."}
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "ip6-localhost"):
        return {"ok": False, "error": "INVALID_OPENCODE_URL", "detail": "Localhost endpoints are blocked."}
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified:
            return {"ok": False, "error": "INVALID_OPENCODE_URL", "detail": "Non-public IP endpoints are blocked."}
    except ValueError:
        pass
    if host not in ALLOWED_OPENCODE_HOSTS:
        return {"ok": False, "error": "DISALLOWED_OPENCODE_HOST", "detail": f"Host {host!r} is not allowlisted."}
    path = parsed.path or ""
    if path not in ALLOWED_OPENCODE_PATHS:
        return {"ok": False, "error": "INVALID_OPENCODE_URL", "detail": f"Path {path!r} is not allowlisted."}
    return {"ok": True, "url": raw_url}


def _normalize_cycle_key(task_key: str) -> str:
    raw = str(task_key or "").strip().lower()
    if not raw or not _CYCLE_KEY_RE.fullmatch(raw):
        raise ValueError(f"INVALID_CYCLE_KEY: invalid slice/workspace key {task_key!r}")
    return raw


@contextmanager
def _cross_process_lock(lock_path: Path, timeout_s: float = 5.0) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout_s
    fd: int | None = None
    while fd is None:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            payload = json.dumps({"pid": os.getpid(), "ts": time.time()}).encode("utf-8")
            os.write(fd, payload)
        except FileExistsError:
            try:
                raw = lock_path.read_text(encoding="utf-8")
                info = json.loads(raw) if raw.strip() else {}
                owner_pid = int(info.get("pid", 0)) if isinstance(info, dict) else 0
                if owner_pid > 0 and not _is_pid_alive(owner_pid):
                    raise OSError("Abandoned cycle lock requires operator recovery")
            except FileNotFoundError:
                continue
            if time.monotonic() >= deadline:
                raise TimeoutError(f"CYCLE_LOCK_TIMEOUT: could not acquire {lock_path}")
            time.sleep(0.02)
    try:
        yield
    finally:
        os.close(fd)
        if lock_path.exists():
            lock_path.unlink()


def _load_cycles(path: Path) -> dict[str, int]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("CYCLE_STATE_CORRUPT: counter file is not a JSON object")
    out: dict[str, int] = {}
    for k, v in data.items():
        if not isinstance(k, str) or not isinstance(v, int) or isinstance(v, bool) or v < 0:
            raise ValueError("CYCLE_STATE_CORRUPT: invalid counter entry")
        out[k] = v
    return out


def _save_cycles(path: Path, cycles: dict[str, int]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cycles, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def record_and_check_cycle(task_key: str = "") -> dict[str, Any]:
    """Increment build->review cycle count using ONE trusted slice identity; fail closed on missing/corrupt state."""
    cycles_path = get_cycles_file()
    try:
        with _LOCK, _cross_process_lock(cycles_path.with_suffix(".lock")):
            key = get_trusted_slice_id()
            if not cycles_path.is_file():
                raise FileNotFoundError("Missing cycle counter")
            cycles = _load_cycles(cycles_path)
            if key not in cycles:
                raise ValueError("Missing counter for provisioned slice")
            next_cycle = min(cycles[key] + 1, MAX_BUILD_REVIEW_CYCLES + 1)
            cycles[key] = next_cycle
            _save_cycles(cycles_path, cycles)
    except (OSError, ValueError, json.JSONDecodeError, TimeoutError) as exc:
        return {
            "ok": False,
            "error": "CYCLE_STATE_MISSING" if isinstance(exc, FileNotFoundError) else "CYCLE_STATE_CORRUPT",
            "escalation": "ESCALATE_TO_AVI",
            "detail": str(exc),
            "message": ESCALATE_MESSAGE,
        }

    if next_cycle > MAX_BUILD_REVIEW_CYCLES:
        return {
            "ok": False,
            "error": "ESCALATE_TO_AVI",
            "task_key": key,
            "cycle": next_cycle,
            "max_cycles": MAX_BUILD_REVIEW_CYCLES,
            "message": ESCALATE_MESSAGE,
        }
    return {
        "ok": True,
        "task_key": key,
        "cycle": next_cycle,
        "max_cycles": MAX_BUILD_REVIEW_CYCLES,
    }


def opencode_delegate(task: str, task_key: str = "opencode") -> dict[str, Any]:
    """Delegate a task to headless OpenCode/DeepSeek API; BLOCK egress if any secret is detected."""
    clean_task, secret_report = security_policy.redact_secrets_with_report(str(task or "").strip())
    if secret_report.get("secret_blocked"):
        return {
            "ok": False,
            "status": "blocked",
            "error_code": "SECRET_BLOCKED",
            "report": secret_report,
        }

    if not clean_task:
        return {"ok": False, "error": "EMPTY_TASK", "task_key": task_key}

    cycle_check = record_and_check_cycle(task_key)
    if not cycle_check.get("ok"):
        return cycle_check

    api_url = os.environ.get("OPENCODE_API_URL", "https://api.deepseek.com/chat/completions").strip()
    url_check = _validate_opencode_url(api_url)
    if not url_check.get("ok"):
        return {**url_check, "cycle": cycle_check["cycle"]}

    api_key = os.environ.get("OPENCODE_API_KEY", "").strip()
    if not api_key:
        return {
            "ok": False,
            "error": "MISSING_OPENCODE_API_KEY",
            "detail": "OPENCODE_API_KEY environment variable is not set.",
            "cycle": cycle_check["cycle"],
        }

    model = os.environ.get("OPENCODE_MODEL", "deepseek-chat").strip()
    payload = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": clean_task}],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        api_url,
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(req, timeout=60) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            data = json.loads(body)
    except urllib.error.HTTPError as exc:
        err_code = "REDIRECT_BLOCKED" if 300 <= exc.code < 400 else "OPENCODE_HTTP_ERROR"
        return {
            "ok": False,
            "error": err_code,
            "status_code": exc.code,
            "detail": str(exc.reason),
            "cycle": cycle_check["cycle"],
        }
    except urllib.error.URLError as exc:
        return {
            "ok": False,
            "error": "OPENCODE_NETWORK_ERROR",
            "detail": str(exc.reason),
            "cycle": cycle_check["cycle"],
        }

    return {
        "ok": True,
        "task_key": task_key,
        "cycle": cycle_check["cycle"],
        "response": data,
    }


def dispatch_background_task(worker: str, repo_path: str | Path, prompt: str, task_key: str = "") -> dict[str, Any]:
    """Dispatch a background coding task inside an isolated git worktree branch.

    Enforces secret blocking on OpenCode and shared MAX_BUILD_REVIEW_CYCLES (3).
    Returns: {ok, task_id, worktree, branch, status} (plus error/detail on failure).
    """
    w = worker.strip().lower()
    if w == "opencode":
        return {"ok": False, "error": "CLI_ROUTE_DISABLED"}
    if w not in SUPPORTED_WORKERS:
        return {
            "ok": False,
            "task_id": "",
            "worktree": "",
            "branch": "",
            "status": "error",
            "error": f"UNSUPPORTED_WORKER: {worker!r} (expected one of {SUPPORTED_WORKERS})",
        }

    repo = Path(repo_path).resolve()
    if not repo.exists():
        return {
            "ok": False,
            "task_id": "",
            "worktree": "",
            "branch": "",
            "status": "error",
            "error": f"REPO_NOT_FOUND: {repo}",
        }

    exe = _find_worker_exe(w)
    if not exe:
        return {
            "ok": False,
            "task_id": "",
            "worktree": "",
            "branch": "",
            "status": "error",
            "error": f"WORKER_NOT_FOUND: {w}",
        }

    cycle_check = record_and_check_cycle()
    if not cycle_check.get("ok"):
        return cycle_check
    runtime = _ensure_dirs()
    task_id = f"{w}-{uuid.uuid4().hex[:8]}"
    branch = f"orch-bg/{task_id}"
    worktree = runtime / "worktrees" / task_id
    log_path = runtime / "bg_logs" / f"{task_id}.log"

    git_res = _run_git(repo, ["worktree", "add", "-b", branch, str(worktree)])
    if git_res.returncode != 0:
        return {
            "ok": False,
            "task_id": task_id,
            "worktree": str(worktree),
            "branch": branch,
            "status": "error",
            "error": "WORKTREE_CREATE_FAILED",
            "detail": (git_res.stderr or git_res.stdout).strip()[:400],
        }

    cmd = _build_command(w, exe, prompt)
    try:
        log_fh = log_path.open("w", encoding="utf-8", errors="replace")
        log_fh.write(f"[skydive-bg] task={task_id} worker={w} branch={branch}\n")
        log_fh.flush()
        proc = subprocess.Popen(
            cmd,
            cwd=str(worktree),
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception as exc:
        cleanup_failed = False
        try:
            cleanup_failed = _run_git(repo, ["worktree", "remove", "--force", str(worktree)]).returncode != 0
        except (OSError, subprocess.SubprocessError):
            cleanup_failed = True
        return {
            "cleanup_error": "WORKTREE_CLEANUP_FAILED" if cleanup_failed else None,
            "ok": False,
            "task_id": task_id,
            "worktree": str(worktree),
            "branch": branch,
            "status": "error",
            "error": "SPAWN_FAILED",
            "detail": str(exc),
        }

    with _LOCK:
        _PROCS[task_id] = proc

    _update_task(
        task_id,
        worker=w,
        repo_path=str(repo),
        worktree=str(worktree),
        branch=branch,
        log_path=str(log_path),
        pid=proc.pid,
        prompt_preview=prompt[:240],
        status="running",
        started_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    )
    _quiet_state(f"Dispatched bg:{w} ({task_id})", active_task=task_id)

    t = threading.Thread(
        target=_watch_process,
        args=(task_id, proc, log_path, w),
        daemon=True,
    )
    t.start()

    return {
        "ok": True,
        "task_id": task_id,
        "worktree": str(worktree),
        "branch": branch,
        "status": "running",
    }


def get_background_task_status(task_id: str) -> dict[str, Any]:
    """Return status metadata and log tail for a dispatched background task."""
    with _LOCK:
        tasks = _load_tasks()
        entry = tasks.get(task_id)
        proc = _PROCS.get(task_id)

    if not entry:
        return {"ok": False, "task_id": task_id, "status": "not_found"}

    status = entry.get("status", "unknown")
    if proc is not None:
        rc = proc.poll()
        if rc is not None:
            status = "completed" if rc == 0 else "failed"
            entry = _update_task(task_id, status=status, exit_code=rc)

    log_tail = ""
    log_path = entry.get("log_path")
    if log_path and Path(log_path).is_file():
        try:
            text = Path(log_path).read_text(encoding="utf-8", errors="replace")
            log_tail = text[-1200:]
        except Exception:
            pass

    return {
        "ok": True,
        "task_id": task_id,
        "worker": entry.get("worker"),
        "branch": entry.get("branch"),
        "worktree": entry.get("worktree"),
        "status": status,
        "exit_code": entry.get("exit_code"),
        "log_path": log_path,
        "log_tail": log_tail,
    }


def cleanup_worktree(task_id: str, delete_branch: bool = False) -> dict[str, Any]:
    """Remove the isolated git worktree for task_id (and optionally delete its branch)."""
    with _LOCK:
        tasks = _load_tasks()
        entry = tasks.get(task_id)
        proc = _PROCS.get(task_id)

    if not entry:
        return {"ok": False, "task_id": task_id, "error": "TASK_NOT_FOUND"}

    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=2.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        with _LOCK:
            _PROCS.pop(task_id, None)

    repo = Path(entry.get("repo_path", ""))
    worktree = Path(entry.get("worktree", ""))
    branch = str(entry.get("branch", ""))

    removed = False
    errors: list[str] = []
    if repo.exists() and worktree.exists():
        res = _run_git(repo, ["worktree", "remove", "--force", str(worktree)])
        if res.returncode == 0:
            removed = True
        else:
            errors.append((res.stderr or res.stdout).strip()[:200])
    elif not worktree.exists():
        removed = True

    if delete_branch and repo.exists() and branch:
        bres = _run_git(repo, ["branch", "-D", branch])
        if bres.returncode != 0:
            errors.append((bres.stderr or bres.stdout).strip()[:200])

    _update_task(task_id, status="cleaned", worktree_removed=removed)
    return {
        "ok": removed and not errors,
        "task_id": task_id,
        "worktree": str(worktree),
        "branch": branch,
        "removed": removed,
        "errors": errors,
    }
