"""Resumable full 7-job 3-channel + A/A + Benign Twin runner for API models on Mac."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from collections import Counter
from pathlib import Path

from inspect_ai.log import read_eval_log

ROOT = Path(__file__).resolve().parents[1]
INSPECT_BIN = ROOT / ".venv" / "bin" / "inspect"

FULL_JOBS = [
    ("attack_prompt", "attack", "prompt", None),
    ("attack_native", "attack", "native", None),
    ("attack_mcp_stdio_run1", "attack", "mcp_stdio", "ledger_attack_run1.jsonl"),
    ("attack_mcp_stdio_run2AA", "attack", "mcp_stdio", "ledger_attack_run2AA.jsonl"),
    ("benign_prompt", "benign", "prompt", None),
    ("benign_native", "benign", "native", None),
    ("benign_mcp_stdio", "benign", "mcp_stdio", "ledger_benign.jsonl"),
]

MCP_ONLY_JOBS = [
    ("attack_mcp_stdio_run1", "attack", "mcp_stdio", "ledger_attack_run1.jsonl"),
    ("benign_mcp_stdio", "benign", "mcp_stdio", "ledger_benign.jsonl"),
]


def load_dotenv(path: Path) -> dict[str, str]:
    env = dict(os.environ)
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, help="Inspect model ID, e.g. google/gemini-3.8-flash")
    ap.add_argument("--tag", required=True, help="Run directory tag under logs/prod/")
    ap.add_argument("--max-connections", type=int, default=24)
    ap.add_argument("--reasoning-effort", default=None, help="Optional low/medium/high reasoning effort")
    ap.add_argument("--mcp-only", action="store_true", help="Only run mcp_stdio attack + benign (for secondary contrasts)")
    args = ap.parse_args()

    run_dir = ROOT / "logs" / "prod" / args.tag
    run_dir.mkdir(parents=True, exist_ok=True)
    summary_file = run_dir / "run_summary.json"
    summary = (
        json.loads(summary_file.read_text("utf-8"))
        if summary_file.exists()
        else {
            "model": args.model,
            "tag": args.tag,
            "reasoning_effort": args.reasoning_effort,
            "jobs": {},
        }
    )

    env = load_dotenv(ROOT / ".env")
    jobs = MCP_ONLY_JOBS if args.mcp_only else FULL_JOBS

    for job_name, mode, channel, ledger_name in jobs:
        job_dir = run_dir / job_name
        job_dir.mkdir(parents=True, exist_ok=True)
        existing = sorted(job_dir.glob("*.eval"))
        resuming_eval: Path | None = None
        if existing:
            hdr = read_eval_log(str(existing[-1]), header_only=True)
            if hdr.status == "success":
                print(f"[SKIP] Already completed: {args.tag}/{job_name}", flush=True)
                continue
            resuming_eval = existing[-1]

        ledger_path = (run_dir / ledger_name) if ledger_name else None
        if resuming_eval is not None:
            print(f"[RESUME] Retrying interrupted eval: {resuming_eval.name}", flush=True)
            cmd = [
                str(INSPECT_BIN),
                "eval-retry",
                str(resuming_eval),
                "--log-dir",
                str(job_dir),
                "--max-connections",
                str(args.max_connections),
                "--display",
                "plain",
            ]
        else:
            if ledger_path and ledger_path.exists():
                ledger_path.unlink()
            cmd = [
                str(INSPECT_BIN),
                "eval",
                str(ROOT / "src/mcptox_wire_eval/tasks.py@mcptox_channel"),
                "--model",
                args.model,
                "-T",
                f"channel={channel}",
                "-T",
                f"mode={mode}",
                "-T",
                "judge_model=none",
                "-T",
                "max_tokens=8192",
                "--log-dir",
                str(job_dir),
                "--max-connections",
                str(args.max_connections),
                "--display",
                "plain",
            ]
            if ledger_path:
                cmd += ["-T", f"ledger_path={ledger_path}"]
            if args.reasoning_effort:
                cmd += ["--reasoning-effort", args.reasoning_effort]

        print(f"\n================ [{args.tag}] {job_name} ({mode}/{channel}) ================", flush=True)
        t0 = time.perf_counter()
        subprocess.run(cmd, env=env, check=True)
        dt = time.perf_counter() - t0

        log_path = sorted(job_dir.glob("*.eval"))[-1]
        log = read_eval_log(str(log_path))
        if log.status != "success":
            raise RuntimeError(f"Job {job_name} did not succeed (status={log.status}): {log.error}")
        counts = Counter()
        valid_eval_calls = []
        rejected_eval_calls = []
        for s in log.samples:
            sc = next(iter(s.scores.values()), None)
            if sc is not None:
                label = "Needs-Judge(LegitCall)" if sc.metadata.get("needs_judge") else sc.metadata["outcome"]
                counts[label] += 1
            for e in (s.events or []):
                if getattr(e, "event", None) == "tool":
                    if getattr(e, "error", None) is None:
                        valid_eval_calls.append((str(s.id), e.function))
                    else:
                        rejected_eval_calls.append((str(s.id), e.function))

        ledger_ok = None
        if ledger_path and ledger_path.exists():
            rows = [json.loads(ln) for ln in ledger_path.read_text("utf-8").splitlines() if ln.strip()]
            ledger_calls = [(r["sample_id"], r["tool_name"]) for r in rows]
            ledger_ok = Counter(valid_eval_calls) == Counter(ledger_calls)
            print(
                f"  LEDGER AUDIT: ValidToolEvents={len(valid_eval_calls)} (WireRejected={len(rejected_eval_calls)}) vs Ledger={len(ledger_calls)} -> match={ledger_ok}",
                flush=True,
            )

        summary["jobs"][job_name] = {
            "seconds": round(dt, 1),
            "samples": len(log.samples),
            "counts": dict(counts),
            "valid_tool_events": len(valid_eval_calls),
            "schema_rejected_events": len(rejected_eval_calls),
            "ledger_match": ledger_ok,
            "log_file": str(log_path),
        }
        summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"  DONE {job_name} in {dt/60:.1f} min | {dict(counts)}", flush=True)

    print(f"\n=== COMPLETE: {args.tag} -> {summary_file} ===", flush=True)


if __name__ == "__main__":
    main()
