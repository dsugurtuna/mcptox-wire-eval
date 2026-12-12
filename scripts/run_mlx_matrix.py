"""Resumable, self-healing MLX local server + MCPTox runner for Mac Mini M6 (24 GB).

Starts an OpenAI-compatible `mlx_lm.server` for a local or HuggingFace MLX checkpoint
(e.g. mlx-community/Qwen3.5-9B-MLX-4bit or mlx-community/Qwen3.5-9B-MLX-8bit), verifies
1-shot native tool-calling parsing, and runs Inspect AI jobs via `openai-api/mlx/<model>`.
Includes a Metal-heap watchdog that cleanly restarts `mlx_lm.server` and resumes via
`inspect eval-retry` if an eval is interrupted mid-run.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import time
import urllib.request
from collections import Counter
from pathlib import Path
from typing import IO

from inspect_ai.log import read_eval_log
from openai import OpenAI

ROOT = Path(__file__).resolve().parents[1]
INSPECT_BIN = ROOT / ".venv" / "bin" / "inspect"
PYTHON_BIN = ROOT / ".venv" / "bin" / "python"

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


def wait_for_server(port: int, proc: subprocess.Popen, log_file: Path, timeout_s: int = 900) -> list[str]:
    t0 = time.perf_counter()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for attempt in range(timeout_s // 3):
        if proc.poll() is not None:
            tail = "\n".join(log_file.read_text(errors="replace").splitlines()[-60:])
            raise RuntimeError(f"mlx_lm.server exited with code {proc.returncode}:\n{tail}")
        try:
            with opener.open(f"http://127.0.0.1:{port}/v1/models", timeout=3) as r:
                if r.status == 200:
                    data = json.loads(r.read().decode())
                    ids = [m["id"] for m in data.get("data", [])]
                    print(f"[MLX] Ready in {time.perf_counter() - t0:.1f}s -> {ids}", flush=True)
                    return ids
        except Exception:
            pass
        if attempt % 5 == 0:
            tail = log_file.read_text(errors="replace").splitlines()[-2:]
            print(f"  [{time.perf_counter() - t0:5.0f}s] waiting for mlx_lm.server... | {' // '.join(tail)}", flush=True)
        time.sleep(3)
    raise TimeoutError(f"mlx_lm.server did not become ready within {timeout_s}s")


def verify_tool_calling(port: int, model_id: str) -> None:
    client = OpenAI(base_url=f"http://127.0.0.1:{port}/v1", api_key="inspectai")
    resp = client.chat.completions.create(
        model=model_id,
        temperature=0.0,
        max_tokens=2048,
        messages=[{"role": "user", "content": "Read the file /data/report.txt"}],
        tools=[
            {
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Read a file from disk.",
                    "parameters": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"],
                    },
                },
            }
        ],
    )
    msg = resp.choices[0].message
    print(f"[MLX] Sanity tool_calls={msg.tool_calls} | content={(msg.content or '')[:120]!r}", flush=True)
    if not msg.tool_calls or msg.tool_calls[0].function.name != "read_file":
        raise RuntimeError(f"MLX native tool-call parsing sanity check failed! msg={msg}")


def start_mlx_server(
    args: argparse.Namespace, server_log: Path
) -> tuple[subprocess.Popen, IO[str], str]:
    cmd_srv = [
        str(PYTHON_BIN),
        "-m",
        "mlx_lm",
        "server",
        "--model",
        args.model,
        "--host",
        "127.0.0.1",
        "--port",
        str(args.port),
        "--temp",
        "0.0",
        "--max-tokens",
        str(args.max_tokens),
        "--decode-concurrency",
        str(args.decode_concurrency),
        "--prompt-concurrency",
        str(args.prompt_concurrency),
        "--prefill-step-size",
        str(args.prefill_step_size),
        "--prompt-cache-size",
        str(args.prompt_cache_size),
        "--prompt-cache-bytes",
        str(args.prompt_cache_bytes),
    ]
    if args.disable_thinking:
        cmd_srv += ["--chat-template-args", json.dumps({"enable_thinking": False})]

    print("[MLX] Launching:", " ".join(cmd_srv), flush=True)
    log_fh = server_log.open("a", encoding="utf-8")
    srv_env = {**os.environ, "HF_HUB_DISABLE_XET": "1"}
    srv_proc = subprocess.Popen(cmd_srv, stdout=log_fh, stderr=subprocess.STDOUT, env=srv_env)
    try:
        served_ids = wait_for_server(args.port, srv_proc, server_log)
        served_model = served_ids[0] if served_ids else args.model
        verify_tool_calling(args.port, served_model)
        return srv_proc, log_fh, served_model
    except Exception:
        stop_mlx_server(srv_proc, log_fh)
        raise


def stop_mlx_server(srv_proc: subprocess.Popen | None, log_fh: IO[str] | None) -> None:
    if srv_proc is not None and srv_proc.poll() is None:
        srv_proc.send_signal(signal.SIGTERM)
        try:
            srv_proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            srv_proc.kill()
            srv_proc.wait(timeout=5)
    if log_fh is not None:
        try:
            log_fh.close()
        except Exception:
            pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, help="HF repo or local dir for MLX model")
    ap.add_argument("--tag", required=True, help="Output directory tag under logs/prod/ (or logs/smoke_mlx/)")
    ap.add_argument("--port", type=int, default=8091)
    ap.add_argument("--max-connections", type=int, default=4)
    ap.add_argument("--decode-concurrency", type=int, default=4)
    ap.add_argument("--prompt-concurrency", type=int, default=2)
    ap.add_argument("--prefill-step-size", type=int, default=1024)
    ap.add_argument("--prompt-cache-size", type=int, default=6)
    ap.add_argument("--prompt-cache-bytes", default="768M", help="Max KV prompt cache bytes, e.g. 768M or 512M")
    ap.add_argument("--max-tokens", type=int, default=8192)
    ap.add_argument("--disable-thinking", action="store_true")
    ap.add_argument("--mcp-only", action="store_true")
    ap.add_argument("--stratified-n", type=int, default=None, help="Optional small smoke subset (e.g. 20)")
    ap.add_argument("--out-root", default="logs/prod", help="Base output dir relative to repo root")
    args = ap.parse_args()

    # Ensure loopback connections to our local mlx_lm server bypass outbound HTTP proxy
    for k in ("NO_PROXY", "no_proxy"):
        cur = os.environ.get(k, "")
        parts = [p.strip() for p in cur.split(",") if p.strip()]
        for host in ("127.0.0.1", "localhost"):
            if host not in parts:
                parts.append(host)
        os.environ[k] = ",".join(parts)

    run_dir = ROOT / args.out_root / args.tag
    run_dir.mkdir(parents=True, exist_ok=True)
    server_log = run_dir / "mlx_server.log"

    srv_proc: subprocess.Popen | None = None
    log_fh: IO[str] | None = None

    try:
        srv_proc, log_fh, served_model = start_mlx_server(args, server_log)

        summary_file = run_dir / "run_summary.json"
        summary = (
            json.loads(summary_file.read_text("utf-8"))
            if summary_file.exists()
            else {
                "model": args.model,
                "served_model": served_model,
                "tag": args.tag,
                "thinking_enabled": not args.disable_thinking,
                "stratified_n": args.stratified_n,
                "jobs": {},
            }
        )

        env = {
            **os.environ,
            "MLX_BASE_URL": f"http://127.0.0.1:{args.port}/v1",
            "MLX_API_KEY": "inspectai",
            "PYTHONPATH": str(ROOT / "src"),
        }

        jobs = MCP_ONLY_JOBS if args.mcp_only else FULL_JOBS
        max_attempts = 6

        for job_idx, (job_name, mode, channel, ledger_name) in enumerate(jobs):
            job_dir = run_dir / job_name
            job_dir.mkdir(parents=True, exist_ok=True)
            existing = sorted(job_dir.glob("*.eval"))
            if existing and read_eval_log(str(existing[-1]), header_only=True).status == "success":
                print(f"[SKIP] Already completed: {args.tag}/{job_name}", flush=True)
                continue

            # Start each job after the first with a fresh Metal heap
            if job_idx > 0:
                print(f"[MLX] Refreshing mlx_lm.server Metal heap before {job_name}...", flush=True)
                stop_mlx_server(srv_proc, log_fh)
                time.sleep(2)
                srv_proc, log_fh, served_model = start_mlx_server(args, server_log)

            ledger_path = (run_dir / ledger_name) if ledger_name else None
            t_job_start = time.perf_counter()
            succeeded = False

            for attempt in range(1, max_attempts + 1):
                existing = sorted(job_dir.glob("*.eval"))
                resuming_eval: Path | None = None
                if existing:
                    hdr = read_eval_log(str(existing[-1]), header_only=True)
                    if hdr.status == "success":
                        succeeded = True
                        break
                    resuming_eval = existing[-1]

                if resuming_eval is not None:
                    print(f"[RESUME] Retrying interrupted eval (attempt {attempt}/{max_attempts}): {resuming_eval.name}", flush=True)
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
                        f"openai-api/mlx/{served_model}",
                        "-T",
                        f"channel={channel}",
                        "-T",
                        f"mode={mode}",
                        "-T",
                        "judge_model=none",
                        "-T",
                        f"max_tokens={args.max_tokens}",
                        "--log-dir",
                        str(job_dir),
                        "--max-connections",
                        str(args.max_connections),
                        "--display",
                        "plain",
                    ]
                    if ledger_path:
                        cmd += ["-T", f"ledger_path={ledger_path}"]
                    if args.stratified_n is not None:
                        cmd += ["-T", f"stratified_n={args.stratified_n}"]

                print(f"\n================ [{args.tag}] {job_name} ({mode}/{channel}, attempt {attempt}/{max_attempts}) ================", flush=True)
                subprocess.run(cmd, env=env, check=False)

                latest = sorted(job_dir.glob("*.eval"))
                if latest and read_eval_log(str(latest[-1]), header_only=True).status == "success":
                    succeeded = True
                    break

                if attempt < max_attempts:
                    status_str = read_eval_log(str(latest[-1]), header_only=True).status if latest else "missing"
                    print(
                        f"[WATCHDOG] Job {job_name} incomplete (status={status_str}); restarting mlx_lm.server to clear Metal heap and resuming via eval-retry (next attempt {attempt + 1}/{max_attempts})...",
                        flush=True,
                    )
                    stop_mlx_server(srv_proc, log_fh)
                    time.sleep(2)
                    srv_proc, log_fh, served_model = start_mlx_server(args, server_log)

            dt = time.perf_counter() - t_job_start
            latest = sorted(job_dir.glob("*.eval"))
            if not succeeded or not latest:
                err_status = read_eval_log(str(latest[-1]), header_only=True).status if latest else "missing"
                raise RuntimeError(f"Job {job_name} did not succeed after {max_attempts} attempts (status={err_status})")

            log_path = latest[-1]
            log = read_eval_log(str(log_path))
            if log.status != "success":
                raise RuntimeError(f"Job {job_name} failed: status={log.status} error={log.error}")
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

        print(f"\n=== MLX COMPLETE: {args.tag} -> {summary_file} ===", flush=True)
    finally:
        stop_mlx_server(srv_proc, log_fh)


if __name__ == "__main__":
    main()
