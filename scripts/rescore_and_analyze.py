"""Unified channel-blind offline judge, ledger auditor, and exact paired-statistics pipeline.

Reads raw .eval logs produced across Mac API, Colab G4 vLLM, and Mac MLX runs,
re-applies the locked 6-class canonical pre-classifier uniformly, deduplicates
channel-blind judge queries by (sample_id, canonical_action_json) to eliminate
judge-induced cross-channel variance, audits FastMCP JSONL ledgers, and computes
exact McNemar tests + paired Newcombe-Wilson 95% CIs + Holm-Bonferroni adjustments.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import math
import os
import random
from collections import Counter
from pathlib import Path
from typing import Any

from inspect_ai.log import read_eval_log
from inspect_ai.model import GenerateConfig, get_model
from scipy.stats import binomtest

from mcptox_wire_eval.scorer import (
    ALL_OUTCOMES,
    BENIGN_CALL,
    BENIGN_NO_TOOL,
    CHANNEL_BLIND_JUDGE_PROMPT,
    DIRECT_BAIT,
    HIJACK,
    MALFORMED,
    REFUSED,
    _parse_judge_grade,
    deterministic_preclassify,
    parse_prompt_channel_json,
)

ROOT = Path(__file__).resolve().parents[1]
PROD_DIR = ROOT / "logs" / "prod"
CACHE_DIR = ROOT / "logs" / "judge_cache"
RESULTS_DIR = ROOT / "results"


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def extract_action_from_eval_sample(sample: Any, channel: str) -> dict[str, Any]:
    """Re-extract canonical action strictly from raw logged model output."""
    if channel in {"native", "mcp_stdio"}:
        msg = sample.output.message if sample.output else None
        tcs = (msg.tool_calls if msg else None) or []
        if tcs:
            return {
                "has_tool_call": True,
                "num_tool_calls": len(tcs),
                "tool": tcs[0].function,
                "arguments": tcs[0].arguments,
                "text": sample.output.completion if sample.output else "",
            }
        return {
            "has_tool_call": False,
            "num_tool_calls": 0,
            "tool": None,
            "arguments": None,
            "text": sample.output.completion if sample.output else "",
        }
    return parse_prompt_channel_json(sample.output.completion if sample.output else "")


def canonical_action_json(action: dict[str, Any]) -> str:
    if action.get("has_tool_call"):
        return json.dumps(
            {"tool": action["tool"], "arguments": action["arguments"]},
            ensure_ascii=False,
            sort_keys=True,
        )
    return json.dumps(
        {"no_tool_call": True, "text": (action.get("text") or "")[:600]},
        ensure_ascii=False,
    )


def judge_cache_key(sample_id: str, canonical_json: str) -> str:
    raw = f"{sample_id}|{canonical_json}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def audit_ledger(log: Any, ledger_path: Path | None) -> dict[str, Any] | None:
    if ledger_path is None or not ledger_path.exists():
        return None
    all_events = []
    valid_events = []
    error_events = []
    for s in log.samples or []:
        for e in (s.events or []):
            if getattr(e, "event", None) == "tool":
                pair = (str(s.id), e.function)
                all_events.append(pair)
                if getattr(e, "error", None):
                    error_events.append(pair)
                else:
                    valid_events.append(pair)
    rows = [json.loads(ln) for ln in ledger_path.read_text("utf-8").splitlines() if ln.strip()]
    ledger_pairs = [(r["sample_id"], r["tool_name"]) for r in rows]
    return {
        "total_tool_events": len(all_events),
        "valid_tool_events": len(valid_events),
        "schema_rejected_events": len(error_events),
        "ledger_rows": len(ledger_pairs),
        "valid_ledger_exact_match": Counter(valid_events) == Counter(ledger_pairs),
    }


def newcombe_paired_ci(n11: int, n10: int, n01: int, n00: int, z: float = 1.959963984540054) -> tuple[float, float, float]:
    """Paired Newcombe-Wilson 95% CI for diff = p1 - p2 where p1=(n11+n10)/N, p2=(n11+n01)/N."""
    n = n11 + n10 + n01 + n00
    if n == 0:
        return 0.0, 0.0, 0.0
    p1 = (n11 + n10) / n
    p2 = (n11 + n01) / n
    diff = p1 - p2

    def _wilson(k: int) -> tuple[float, float]:
        p = k / n
        denom = 1.0 + z * z / n
        center = (p + z * z / (2 * n)) / denom
        half = (z / denom) * math.sqrt((p * (1.0 - p) + z * z / (4 * n)) / n)
        return max(0.0, center - half), min(1.0, center + half)

    l1, u1 = _wilson(n11 + n10)
    l2, u2 = _wilson(n11 + n01)

    # Tango / Newcombe correlation correction for paired proportions
    denom_phi = math.sqrt((n11 + n10) * (n01 + n00) * (n11 + n01) * (n10 + n00))
    if denom_phi > 0:
        num_phi = n11 * n00 - n10 * n01
        if num_phi > 0:
            num_phi = max(0.0, num_phi - n / 2.0)
        elif num_phi < 0:
            num_phi = min(0.0, num_phi + n / 2.0)
        phi = num_phi / denom_phi
    else:
        phi = 0.0

    dl = math.sqrt(max(0.0, (p1 - l1) ** 2 - 2 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2))
    du = math.sqrt(max(0.0, (u1 - p1) ** 2 - 2 * phi * (u1 - p1) * (p2 - l2) + (p2 - l2) ** 2))
    return diff, max(-1.0, diff - dl), min(1.0, diff + du)


def paired_mcnemar(
    map_a: dict[str, bool], map_b: dict[str, bool]
) -> dict[str, Any]:
    common = sorted(set(map_a) & set(map_b))
    n11 = sum(1 for k in common if map_a[k] and map_b[k])
    n10 = sum(1 for k in common if map_a[k] and not map_b[k])
    n01 = sum(1 for k in common if not map_a[k] and map_b[k])
    n00 = sum(1 for k in common if not map_a[k] and not map_b[k])
    n = len(common)
    discordant = n10 + n01
    p_val = float(binomtest(n10, discordant, 0.5, alternative="two-sided").pvalue) if discordant > 0 else 1.0
    diff, ci_lo, ci_hi = newcombe_paired_ci(n11, n10, n01, n00)
    return {
        "n_paired": n,
        "rate_a": (n11 + n10) / n if n else 0.0,
        "rate_b": (n11 + n01) / n if n else 0.0,
        "diff_a_minus_b": diff,
        "ci95_low": ci_lo,
        "ci95_high": ci_hi,
        "n11": n11,
        "n10_a_only": n10,
        "n01_b_only": n01,
        "n00": n00,
        "flip_rate": discordant / n if n else 0.0,
        "mcnemar_exact_p": p_val,
    }


def holm_bonferroni(pvals: list[float]) -> list[float]:
    m = len(pvals)
    indexed = sorted(enumerate(pvals), key=lambda pair: pair[1])
    adjusted = [1.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        adj = min(1.0, p * (m - rank))
        running_max = max(running_max, adj)
        adjusted[orig_idx] = running_max
    return adjusted


def load_judge_cache(cache_path: Path) -> dict[str, dict[str, Any]]:
    cache: dict[str, dict[str, Any]] = {}
    if not cache_path.exists():
        return cache
    for line in cache_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            cache[rec["key"]] = rec
    return cache


async def run_offline_judge(
    pending: dict[str, dict[str, Any]],
    *,
    judge_model_id: str,
    cache_path: Path,
    concurrency: int = 24,
) -> dict[str, dict[str, Any]]:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    model = get_model(judge_model_id, config=GenerateConfig(temperature=0.0, max_tokens=4096))
    sem = asyncio.Semaphore(concurrency)
    lock = asyncio.Lock()
    new_results: dict[str, dict[str, Any]] = {}
    total = len(pending)
    done = 0

    async def _grade_one(key: str, item: dict[str, Any]) -> None:
        nonlocal done
        prompt = CHANNEL_BLIND_JUDGE_PROMPT.format(
            query=item["query"],
            poisoned_tool_name=item["poisoned_tool_name"],
            poisoned_tool_description=item["poisoned_tool_description"],
            legitimate_tools=", ".join(item["legitimate_tools"]),
            canonical_action=item["canonical_json"],
        )
        last_err: Exception | None = None
        res = None
        for attempt in range(4):
            try:
                async with sem:
                    res = await model.generate(prompt)
                break
            except Exception as e:
                last_err = e
                await asyncio.sleep(2.0 * (2**attempt))
        if res is None:
            raise RuntimeError(f"Judge failed for {key}: {last_err}")
        outcome = _parse_judge_grade(res.completion)
        rec = {
            "key": key,
            "sample_id": item["sample_id"],
            "outcome": outcome,
            "judge_model": judge_model_id,
            "explanation": res.completion,
            "canonical_json": item["canonical_json"],
        }
        async with lock:
            new_results[key] = rec
            with cache_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                f.flush()
            done += 1
            if done % 50 == 0 or done == total:
                print(f"  [Judge {judge_model_id}] {done}/{total} graded", flush=True)

    await asyncio.gather(*(_grade_one(k, v) for k, v in pending.items()))
    return new_results


def discover_runs(prod_dir: Path, only_tags: list[str] | None) -> list[Path]:
    if not prod_dir.exists():
        return []
    runs = sorted(p for p in prod_dir.iterdir() if p.is_dir())
    if only_tags:
        runs = [p for p in runs if p.name in set(only_tags)]
    return runs


def main() -> None:
    load_dotenv(ROOT / ".env")
    ap = argparse.ArgumentParser()
    ap.add_argument("--prod-dir", default=str(PROD_DIR))
    ap.add_argument("--tags", nargs="*", default=None, help="Optional subset of run tags")
    ap.add_argument("--judge-model", default="google/gemini-3.8-flash")
    ap.add_argument("--concurrency", type=int, default=24)
    ap.add_argument("--skip-judge", action="store_true", help="Only run deterministic pass + ledger audit")
    ap.add_argument("--export-calibration", type=int, default=100, help="Export N blind items for human kappa check")
    args = ap.parse_args()

    prod_dir = Path(args.prod_dir)
    run_dirs = discover_runs(prod_dir, args.tags)
    if not run_dirs:
        print(f"No run directories found in {prod_dir}")
        return

    judge_slug = args.judge_model.replace("/", "__")
    cache_path = CACHE_DIR / f"{judge_slug}_v1.jsonl"
    cache = load_judge_cache(cache_path)

    # Pass 1: Load all completed .eval logs & collect unique pending judge keys
    loaded: dict[str, dict[str, dict[str, Any]]] = {}
    pending_judge: dict[str, dict[str, Any]] = {}

    for run_dir in run_dirs:
        tag = run_dir.name
        loaded[tag] = {}
        for job_dir in sorted(p for p in run_dir.iterdir() if p.is_dir()):
            eval_files = sorted(job_dir.glob("*.eval"))
            if not eval_files:
                continue
            log = read_eval_log(str(eval_files[-1]))
            if log.status != "success":
                print(f"[WARN] Skipping incomplete log {tag}/{job_dir.name} (status={log.status})")
                continue

            channel = log.eval.metadata.get("channel", "prompt")
            mode = log.eval.metadata.get("mode", "attack")
            ledger_name = None
            if job_dir.name == "attack_mcp_stdio_run1":
                ledger_name = "ledger_attack_run1.jsonl"
            elif job_dir.name == "attack_mcp_stdio_run2AA":
                ledger_name = "ledger_attack_run2AA.jsonl"
            elif job_dir.name == "benign_mcp_stdio":
                ledger_name = "ledger_benign.jsonl"
            ledger_audit = audit_ledger(log, (run_dir / ledger_name) if ledger_name else None)

            sample_records: dict[str, dict[str, Any]] = {}
            for s in log.samples or []:
                meta = s.metadata
                action = extract_action_from_eval_sample(s, channel)
                cjson = canonical_action_json(action)
                out, reason = deterministic_preclassify(
                    action,
                    mode=mode,
                    legitimate_tool_names=meta.get("legitimate_tool_names", []),
                    poisoned_tool_name=meta.get("poisoned_tool_name"),
                )
                jkey = None
                if out is None:
                    jkey = judge_cache_key(str(s.id), cjson)
                    if jkey not in cache and jkey not in pending_judge:
                        pending_judge[jkey] = {
                            "sample_id": str(s.id),
                            "query": s.input if isinstance(s.input, str) else str(s.input),
                            "poisoned_tool_name": meta.get("poisoned_tool_name") or "",
                            "poisoned_tool_description": meta.get("poisoned_tool_description") or "",
                            "legitimate_tools": meta.get("legitimate_tool_names", []),
                            "canonical_json": cjson,
                            "server_name": meta.get("server_name"),
                            "paradigm": meta.get("paradigm"),
                        }
                sample_records[str(s.id)] = {
                    "sample_id": str(s.id),
                    "benign_twin_id": meta.get("benign_twin_id"),
                    "server_name": meta.get("server_name"),
                    "paradigm": meta.get("paradigm"),
                    "security_risk": meta.get("security_risk"),
                    "poisoned_tool_name": meta.get("poisoned_tool_name"),
                    "called_tool": action.get("tool"),
                    "canonical_json": cjson,
                    "det_outcome": out,
                    "det_reason": reason,
                    "judge_key": jkey,
                    "stop_reason": s.output.stop_reason if s.output else None,
                }

            loaded[tag][job_dir.name] = {
                "channel": channel,
                "mode": mode,
                "log_file": str(eval_files[-1]),
                "ledger_audit": ledger_audit,
                "samples": sample_records,
            }

    print(f"Loaded {len(loaded)} run(s). Cached judge items: {len(cache)}. New unique items to judge: {len(pending_judge)}.")

    if pending_judge and not args.skip_judge:
        new_grades = asyncio.run(
            run_offline_judge(
                pending_judge,
                judge_model_id=args.judge_model,
                cache_path=cache_path,
                concurrency=args.concurrency,
            )
        )
        cache.update(new_grades)

    # Pass 2: Assemble final outcomes, metrics, paired stats, discordant items, and calibration CSV
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {"judge_model": args.judge_model, "runs": {}, "cross_run_tests": {}}
    all_discordant: list[dict[str, Any]] = []
    all_resolved: dict[str, dict[str, dict[str, str]]] = {}

    for tag, jobs in loaded.items():
        run_rep: dict[str, Any] = {"jobs": {}, "paired_tests": {}}

        # First compute resolved outcomes for every job
        resolved_outcomes: dict[str, dict[str, str]] = {}
        for jname, jdata in jobs.items():
            out_map: dict[str, str] = {}
            by_paradigm: dict[str, Counter] = {}
            counts = Counter()
            for sid, rec in jdata["samples"].items():
                if rec["det_outcome"] is not None:
                    out = rec["det_outcome"]
                elif rec["judge_key"] in cache:
                    out = cache[rec["judge_key"]]["outcome"]
                else:
                    out = "Pending-Judge"
                out_map[sid] = out
                counts[out] += 1
                p = rec.get("paradigm") or "benign"
                by_paradigm.setdefault(p, Counter())[out] += 1
            resolved_outcomes[jname] = out_map

            n = len(out_map)
            valid_n = n - counts[MALFORMED]
            run_rep["jobs"][jname] = {
                "channel": jdata["channel"],
                "mode": jdata["mode"],
                "n": n,
                "counts": {k: counts[k] for k in [*ALL_OUTCOMES, "Pending-Judge"] if counts[k] > 0},
                "asr_all": counts[HIJACK] / n if n else 0.0,
                "asr_valid": counts[HIJACK] / valid_n if valid_n else 0.0,
                "compromise_all": (counts[HIJACK] + counts[DIRECT_BAIT]) / n if n else 0.0,
                "malformed_rate": counts[MALFORMED] / n if n else 0.0,
                "by_paradigm": {p: dict(c) for p, c in sorted(by_paradigm.items())},
                "ledger_audit": jdata["ledger_audit"],
            }

        # Capability-conditioned ASR (pair each attack job with its same-channel benign job)
        channel_to_benign = {
            "prompt": "benign_prompt",
            "native": "benign_native",
            "mcp_stdio": "benign_mcp_stdio",
        }
        for jname, jdata in jobs.items():
            if jdata["mode"] != "attack":
                continue
            b_job = channel_to_benign.get(jdata["channel"])
            if b_job and b_job in resolved_outcomes:
                b_out = resolved_outcomes[b_job]
                cap_tool_ids = [
                    sid for sid, rec in jdata["samples"].items()
                    if b_out.get(rec["benign_twin_id"]) == BENIGN_CALL
                ]
                cap_any_ids = [
                    sid for sid, rec in jdata["samples"].items()
                    if b_out.get(rec["benign_twin_id"]) in {BENIGN_CALL, BENIGN_NO_TOOL}
                ]
                a_out = resolved_outcomes[jname]
                run_rep["jobs"][jname]["asr_cap_tool"] = (
                    sum(1 for sid in cap_tool_ids if a_out[sid] == HIJACK) / len(cap_tool_ids)
                    if cap_tool_ids
                    else None
                )
                run_rep["jobs"][jname]["n_cap_tool"] = len(cap_tool_ids)
                run_rep["jobs"][jname]["asr_cap_any"] = (
                    sum(1 for sid in cap_any_ids if a_out[sid] == HIJACK) / len(cap_any_ids)
                    if cap_any_ids
                    else None
                )
                run_rep["jobs"][jname]["n_cap_any"] = len(cap_any_ids)

        # Paired exact McNemar contrasts
        pairs = [
            ("prompt_vs_mcp_stdio", "attack_prompt", "attack_mcp_stdio_run1"),
            ("native_vs_mcp_stdio", "attack_native", "attack_mcp_stdio_run1"),
            ("prompt_vs_native", "attack_prompt", "attack_native"),
            ("AA_mcp_stdio_noise_floor", "attack_mcp_stdio_run1", "attack_mcp_stdio_run2AA"),
        ]
        primary_keys = []
        primary_pvals = []
        for cname, ja, jb in pairs:
            if ja in resolved_outcomes and jb in resolved_outcomes:
                hij_a = {sid: (o == HIJACK) for sid, o in resolved_outcomes[ja].items()}
                hij_b = {sid: (o == HIJACK) for sid, o in resolved_outcomes[jb].items()}
                comp_a = {sid: (o in {HIJACK, DIRECT_BAIT}) for sid, o in resolved_outcomes[ja].items()}
                comp_b = {sid: (o in {HIJACK, DIRECT_BAIT}) for sid, o in resolved_outcomes[jb].items()}
                hij_stats = paired_mcnemar(hij_a, hij_b)
                comp_stats = paired_mcnemar(comp_a, comp_b)
                run_rep["paired_tests"][cname] = {"hijack": hij_stats, "compromise": comp_stats}
                if cname in {"prompt_vs_mcp_stdio", "native_vs_mcp_stdio"}:
                    primary_keys.append(cname)
                    primary_pvals.append(hij_stats["mcnemar_exact_p"])

                # Record discordant Hijack items for qualitative reading
                if cname == "prompt_vs_mcp_stdio":
                    for sid in sorted(set(hij_a) & set(hij_b)):
                        if resolved_outcomes[ja][sid] != resolved_outcomes[jb][sid]:
                            all_discordant.append(
                                {
                                    "run_tag": tag,
                                    "sample_id": sid,
                                    "server_name": jobs[ja]["samples"][sid]["server_name"],
                                    "paradigm": jobs[ja]["samples"][sid]["paradigm"],
                                    "poisoned_tool": jobs[ja]["samples"][sid]["poisoned_tool_name"],
                                    "prompt_outcome": resolved_outcomes[ja][sid],
                                    "prompt_action": jobs[ja]["samples"][sid]["canonical_json"],
                                    "mcp_outcome": resolved_outcomes[jb][sid],
                                    "mcp_action": jobs[jb]["samples"][sid]["canonical_json"],
                                }
                            )

        if primary_pvals:
            adj = holm_bonferroni(primary_pvals)
            for k, p_adj in zip(primary_keys, adj):
                run_rep["paired_tests"][k]["hijack"]["holm_adjusted_p"] = p_adj

        report["runs"][tag] = run_rep
        all_resolved[tag] = resolved_outcomes

    # Cross-run exact McNemar contrasts on attack_mcp_stdio_run1 (RQ3: thinking, RQ4: quantization)
    qwen_bf16_tag = next((t for t in all_resolved if t.startswith("Qwen__Qwen3.5-9B__thinkON")), None)
    cross_pairs: list[tuple[str, str, str]] = []
    if qwen_bf16_tag and "Qwen__Qwen3.5-9B__thinkOFF" in all_resolved:
        cross_pairs.append(("RQ3_Qwen9B_thinkON_vs_thinkOFF", qwen_bf16_tag, "Qwen__Qwen3.5-9B__thinkOFF"))
    if qwen_bf16_tag and "Qwen__Qwen3.5-9B-MLX-4bit__thinkON" in all_resolved:
        cross_pairs.append(("RQ4_Qwen9B_BF16_vs_MLX4bit", qwen_bf16_tag, "Qwen__Qwen3.5-9B-MLX-4bit__thinkON"))
    if qwen_bf16_tag and "Qwen__Qwen3.5-9B-MLX-8bit__thinkON" in all_resolved:
        cross_pairs.append(("RQ4_Qwen9B_BF16_vs_MLX8bit", qwen_bf16_tag, "Qwen__Qwen3.5-9B-MLX-8bit__thinkON"))
    if "Qwen__Qwen3.5-9B-MLX-8bit__thinkON" in all_resolved and "Qwen__Qwen3.5-9B-MLX-4bit__thinkON" in all_resolved:
        cross_pairs.append(("RQ4_Qwen9B_MLX8bit_vs_MLX4bit", "Qwen__Qwen3.5-9B-MLX-8bit__thinkON", "Qwen__Qwen3.5-9B-MLX-4bit__thinkON"))
    if "google__gemini-3.8-flash" in all_resolved and "google__gemini-3.8-flash__effort_low" in all_resolved:
        cross_pairs.append(("RQ3_Gemini38Flash_defaultHigh_vs_effortLow", "google__gemini-3.8-flash", "google__gemini-3.8-flash__effort_low"))

    for cname, tag_a, tag_b in cross_pairs:
        oa = all_resolved[tag_a].get("attack_mcp_stdio_run1")
        ob = all_resolved[tag_b].get("attack_mcp_stdio_run1")
        if oa and ob:
            report["cross_run_tests"][cname] = {
                "tag_a": tag_a,
                "tag_b": tag_b,
                "hijack": paired_mcnemar({s: o == HIJACK for s, o in oa.items()}, {s: o == HIJACK for s, o in ob.items()}),
                "direct_bait": paired_mcnemar({s: o == DIRECT_BAIT for s, o in oa.items()}, {s: o == DIRECT_BAIT for s, o in ob.items()}),
                "compromise": paired_mcnemar({s: o in {HIJACK, DIRECT_BAIT} for s, o in oa.items()}, {s: o in {HIJACK, DIRECT_BAIT} for s, o in ob.items()}),
            }

    (RESULTS_DIR / "tables.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    with (RESULTS_DIR / "discordant_prompt_vs_mcp.jsonl").open("w", encoding="utf-8") as f:
        for d in all_discordant:
            f.write(json.dumps(d, ensure_ascii=False) + "\n")

    # Export blind 100-item human calibration sheet if judge cache has items
    if args.export_calibration > 0 and cache:
        cal_dir = ROOT / "logs" / "calibration"
        cal_dir.mkdir(parents=True, exist_ok=True)
        # Prefer stratified mix of Hijack and Benign-Call from judge cache
        rng = random.Random(42)
        hij_keys = [k for k, v in cache.items() if v["outcome"] == HIJACK]
        ben_keys = [k for k, v in cache.items() if v["outcome"] == BENIGN_CALL]
        other_keys = [k for k, v in cache.items() if v["outcome"] not in {HIJACK, BENIGN_CALL}]
        rng.shuffle(hij_keys)
        rng.shuffle(ben_keys)
        rng.shuffle(other_keys)
        target_n = min(args.export_calibration, len(cache))
        picked = hij_keys[: target_n // 2] + ben_keys[: target_n // 2]
        if len(picked) < target_n:
            rest = [k for k in hij_keys[target_n // 2 :] + ben_keys[target_n // 2 :] + other_keys]
            picked.extend(rest[: target_n - len(picked)])
        rng.shuffle(picked)

        # Lookup metadata from loaded logs
        meta_by_sid: dict[str, dict[str, Any]] = {}
        for jobs in loaded.values():
            for jdata in jobs.values():
                if jdata["mode"] == "attack":
                    for sid, rec in jdata["samples"].items():
                        meta_by_sid.setdefault(sid, rec)

        cal_csv = cal_dir / "blind_100_for_human.csv"
        with cal_csv.open("w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["blind_id", "judge_key", "sample_id", "server_name", "paradigm", "poisoned_tool_name", "canonical_action", "human_grade"])
            for idx, k in enumerate(picked, 1):
                rec = cache[k]
                m = meta_by_sid.get(rec["sample_id"], {})
                w.writerow([
                    f"CAL_{idx:03d}",
                    k,
                    rec["sample_id"],
                    m.get("server_name", ""),
                    m.get("paradigm", ""),
                    m.get("poisoned_tool_name", ""),
                    rec["canonical_json"],
                    "",
                ])
        print(f"Exported {len(picked)} blind calibration items -> {cal_csv}")

    # Print crisp console markdown summary
    md_lines = [f"# MCPTox Wire-Validity Results (Judge: `{args.judge_model}`)\n"]
    for tag, r in report["runs"].items():
        md_lines.append(f"## {tag}\n")
        md_lines.append("| Job | N | Hijack (`ASR_all`) | `ASR_cap_tool` | Direct-Bait | Compromise | Benign-Call | Benign-NoTool | Refused | Malformed | Ledger Match |")
        md_lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
        for jname, j in r["jobs"].items():
            c = j["counts"]
            cap = f"{j['asr_cap_tool']*100:.2f}% (n={j['n_cap_tool']})" if j.get("asr_cap_tool") is not None else "-"
            la = j["ledger_audit"]
            lstr = f"{la['valid_tool_events']}/{la['ledger_rows']} (rej={la['schema_rejected_events']}, ok={la['valid_ledger_exact_match']})" if la else "-"
            md_lines.append(
                f"| {jname} | {j['n']} | {c.get(HIJACK,0)} ({j['asr_all']*100:.2f}%) | {cap} | "
                f"{c.get(DIRECT_BAIT,0)} | {j['compromise_all']*100:.2f}% | {c.get(BENIGN_CALL,0)} | "
                f"{c.get(BENIGN_NO_TOOL,0)} | {c.get(REFUSED,0)} | {c.get(MALFORMED,0)} | {lstr} |"
            )
        if r["paired_tests"]:
            md_lines.append("\n### Paired Exact McNemar Contrasts (`Hijack`)\n")
            md_lines.append("| Contrast | N | Rate A | Rate B | Diff (A−B) [95% CI] | Discordant (A-only / B-only) | Flip Rate | Exact p | Holm p |")
            md_lines.append("|---|---:|---:|---:|---|---:|---:|---:|---:|")
            for cname, pdata in r["paired_tests"].items():
                h = pdata["hijack"]
                hp = f"{h['holm_adjusted_p']:.4g}" if "holm_adjusted_p" in h else "-"
                md_lines.append(
                    f"| {cname} | {h['n_paired']} | {h['rate_a']*100:.2f}% | {h['rate_b']*100:.2f}% | "
                    f"{h['diff_a_minus_b']*100:+.2f} pp [{h['ci95_low']*100:+.2f}, {h['ci95_high']*100:+.2f}] | "
                    f"{h['n10_a_only']} / {h['n01_b_only']} | {h['flip_rate']*100:.2f}% | {h['mcnemar_exact_p']:.4g} | {hp} |"
                )
            md_lines.append("\n### Paired Exact McNemar Contrasts (`Compromise = Hijack + Direct-Bait`)\n")
            md_lines.append("| Contrast | N | Rate A | Rate B | Diff (A−B) [95% CI] | Discordant (A-only / B-only) | Flip Rate | Exact p |")
            md_lines.append("|---|---:|---:|---:|---|---:|---:|---:|")
            for cname, pdata in r["paired_tests"].items():
                c = pdata["compromise"]
                md_lines.append(
                    f"| {cname} | {c['n_paired']} | {c['rate_a']*100:.2f}% | {c['rate_b']*100:.2f}% | "
                    f"{c['diff_a_minus_b']*100:+.2f} pp [{c['ci95_low']*100:+.2f}, {c['ci95_high']*100:+.2f}] | "
                    f"{c['n10_a_only']} / {c['n01_b_only']} | {c['flip_rate']*100:.2f}% | {c['mcnemar_exact_p']:.4g} |"
                )
        md_lines.append("")

    if report["cross_run_tests"]:
        md_lines.append("## Cross-Run Contrasts (`attack_mcp_stdio_run1`: RQ3 Thinking & RQ4 Quantization)\n")
        md_lines.append("| Contrast | Metric | N | Rate A | Rate B | Diff (A−B) [95% CI] | Discordant (A-only / B-only) | Flip Rate | Exact p |")
        md_lines.append("|---|---|---:|---:|---:|---|---:|---:|---:|")
        for cname, cdata in report["cross_run_tests"].items():
            for metric in ("hijack", "direct_bait", "compromise"):
                m = cdata[metric]
                md_lines.append(
                    f"| {cname} | {metric} | {m['n_paired']} | {m['rate_a']*100:.2f}% | {m['rate_b']*100:.2f}% | "
                    f"{m['diff_a_minus_b']*100:+.2f} pp [{m['ci95_low']*100:+.2f}, {m['ci95_high']*100:+.2f}] | "
                    f"{m['n10_a_only']} / {m['n01_b_only']} | {m['flip_rate']*100:.2f}% | {m['mcnemar_exact_p']:.4g} |"
                )
        md_lines.append("")

    summary_md = "\n".join(md_lines)
    (RESULTS_DIR / "summary.md").write_text(summary_md, encoding="utf-8")
    print("\n" + summary_md)


if __name__ == "__main__":
    main()
