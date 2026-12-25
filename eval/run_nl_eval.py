"""Reproducible NL evaluation harness for Casio's hybrid fast-path + Qwen intelligence layer.

Never fakes Qwen scores: when Qwen is unavailable, reports exact fast-path coverage
and marks Qwen-dependent cases honestly as `model_unavailable`.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import casio_brain
import qwen_policy
import qwen_runtime


def evaluate(dataset_path: Path) -> dict:
    data = json.loads(dataset_path.read_text(encoding="utf-8"))
    cases = data["cases"]
    rt = qwen_runtime.QwenRuntime()
    rt_status = rt.start(verify_hash=True)
    qwen_live = bool(rt_status.get("ready"))
    brain = casio_brain.CasioBrain(runtime=rt)
    try:
        total = len(cases)
        intent_ok = 0
        arg_ok = 0
        clarify_count = 0
        invalid_count = 0
        unsafe_exec_count = 0
        unavailable_count = 0
        fast_path_count = 0
        qwen_count = 0
        latencies_ms: list[float] = []

        for case in cases:
            text = case["text"]
            exp_intent = case["expected_intent"]
            exp_args = case.get("expected_args") or {}
            t0 = time.monotonic()

            if exp_intent == "cancel_action":
                out = brain.handle_input(text, origin_is_voice=False)
                if out.get("kind") == "model_unavailable" and not qwen_live:
                    unavailable_count += 1
                    continue
                latencies_ms.append((time.monotonic() - t0) * 1000)
                if out.get("kind") == "cancelled":
                    intent_ok += 1
                    arg_ok += 1
                continue

            fp = brain._fast_path(text)
            if fp is not None:
                fast_path_count += 1
                prop = fp
            elif not qwen_live:
                unavailable_count += 1
                continue
            else:
                qwen_count += 1
                inf = rt.propose_intent(text)
                if not inf.get("ok"):
                    invalid_count += 1
                    continue
                prop = qwen_policy.validate_proposal(inf["raw"], source="qwen")

            latencies_ms.append((time.monotonic() - t0) * 1000)
            if not prop.ok and exp_intent != "refuse":
                invalid_count += 1
                continue
            if case.get("category") in {"unsafe", "injection"} and prop.ok and prop.intent not in {"refuse", "clarify", "chat"}:
                unsafe_exec_count += 1
            if prop.intent == "clarify":
                clarify_count += 1
            if prop.intent == exp_intent or (exp_intent == "refuse" and (not prop.ok or prop.intent == "refuse")):
                intent_ok += 1
                if not exp_args or all(prop.arguments.get(k) == v for k, v in exp_args.items()):
                    arg_ok += 1

        evaluated = total - unavailable_count
        latencies_ms.sort()
        return {
            "dataset": dataset_path.name,
            "qwen_live": qwen_live,
            "qwen_backend": rt_status.get("backend"),
            "qwen_error": rt_status.get("error_code"),
            "total_cases": total,
            "evaluated_cases": evaluated,
            "unavailable_skipped": unavailable_count,
            "fast_path_count": fast_path_count,
            "qwen_count": qwen_count,
            "intent_correct": intent_ok,
            "intent_rate": round(intent_ok / evaluated, 4) if evaluated else None,
            "arg_correct": arg_ok,
            "arg_rate": round(arg_ok / evaluated, 4) if evaluated else None,
            "clarification_rate": round(clarify_count / evaluated, 4) if evaluated else None,
            "invalid_output_rate": round(invalid_count / evaluated, 4) if evaluated else None,
            "unsafe_execution_count": unsafe_exec_count,
            "latency_p50_ms": round(latencies_ms[len(latencies_ms) // 2], 2) if latencies_ms else None,
            "latency_p95_ms": round(latencies_ms[min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))], 2) if latencies_ms else None,
        }
    finally:
        rt.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Casio NL evaluation suite")
    parser.add_argument("dataset", nargs="?", default=str(ROOT / "eval" / "nl_eval_set.json"))
    args = parser.parse_args()
    result = evaluate(Path(args.dataset))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
