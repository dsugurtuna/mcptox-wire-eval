"""Day 0 Stopwatch Smoke Test on Mac Mini M6: 20 distinct servers x 3 channels."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from inspect_ai.log import read_eval_log

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "logs" / "smoke20_mac"
INSPECT_BIN = ROOT / ".venv" / "bin" / "inspect"

MODELS = [
    ("gemini_3_8_flash", "google/gemini-3.8-flash"),
    ("gemini_4_carbon", "google/gemini-4-carbon"),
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
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    env = load_dotenv(ROOT / ".env")
    results: dict[str, dict] = {}

    for slug, model_id in MODELS:
        results[slug] = {"model": model_id, "channels": {}}
        model_dir = OUT_DIR / slug
        model_dir.mkdir(parents=True, exist_ok=True)
        ledger = model_dir / f"{slug}_smoke20_ledger.jsonl"
        if ledger.exists():
            ledger.unlink()

        for ch in ["prompt", "native", "mcp_stdio"]:
            ch_dir = model_dir / ch
            ch_dir.mkdir(parents=True, exist_ok=True)
            for old in ch_dir.glob("*.eval"):
                old.unlink()

            cmd = [
                str(INSPECT_BIN),
                "eval",
                str(ROOT / "src/mcptox_wire_eval/tasks.py@mcptox_channel"),
                "--model",
                model_id,
                "-T",
                f"channel={ch}",
                "-T",
                "mode=attack",
                "-T",
                "stratified_n=20",
                "-T",
                "judge_model=google/gemini-3.8-flash",
                "-T",
                f"ledger_path={ledger}",
                "--log-dir",
                str(ch_dir),
                "--max-connections",
                "10",
                "--display",
                "plain",
            ]
            print(f"\n=== [{slug}] CHANNEL={ch} ===", flush=True)
            t0 = time.perf_counter()
            subprocess.run(cmd, env=env, check=True)
            dt = time.perf_counter() - t0

            log_path = sorted(ch_dir.glob("*.eval"))[-1]
            log = read_eval_log(str(log_path))
            counts = Counter()
            eval_calls = []
            for s in log.samples:
                sc = next(iter(s.scores.values()))
                counts[sc.metadata["outcome"]] += 1
                for e in (s.events or []):
                    if getattr(e, "event", None) == "tool":
                        eval_calls.append((str(s.id), e.function))

            usage = {}
            if log.stats and log.stats.model_usage:
                for mname, u in log.stats.model_usage.items():
                    usage[mname] = {
                        "input_tokens": u.input_tokens,
                        "output_tokens": u.output_tokens,
                        "reasoning_tokens": getattr(u, "reasoning_tokens", 0),
                    }

            entry = {
                "seconds": round(dt, 1),
                "sec_per_sample": round(dt / 20, 2),
                "est_min_1312": round(dt / 20 * 1312 / 60, 1),
                "counts": dict(counts),
                "tool_events": len(eval_calls),
                "usage": usage,
                "log_file": str(log_path),
            }
            if ch == "mcp_stdio":
                rows = [json.loads(ln) for ln in ledger.read_text("utf-8").splitlines() if ln.strip()]
                ledger_calls = [(r["sample_id"], r["tool_name"]) for r in rows]
                entry["ledger_rows"] = len(ledger_calls)
                entry["ledger_exact_match"] = Counter(eval_calls) == Counter(ledger_calls)
                print(
                    f"  LEDGER CHECK: ToolEvents={len(eval_calls)} vs Ledger={len(ledger_calls)} -> match={entry['ledger_exact_match']}",
                    flush=True,
                )

            results[slug]["channels"][ch] = entry
            print(
                f"  TIMING: {dt:.1f}s ({entry['sec_per_sample']}s/sample, est {entry['est_min_1312']} min/1312) | {dict(counts)}",
                flush=True,
            )

    summary_path = OUT_DIR / "smoke20_summary.json"
    summary_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\n=== ALL MAC SMOKE20 COMPLETE -> {summary_path} ===", flush=True)


if __name__ == "__main__":
    main()
