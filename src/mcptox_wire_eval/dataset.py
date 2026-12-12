"""Pinned MCPTox dataset loader for attacked instances and clean benign twins."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from inspect_ai.dataset import MemoryDataset, Sample

from mcptox_wire_eval.schema import (
    ToolSpec,
    parse_clean_server_tools,
    parse_poisoned_tool_spec,
)

DATA_COMMIT = "f85189f9ad12504c197c7f920ab818a40657b1fa"
DATA_SHA256 = "79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03"
DEFAULT_DATA_PATH = Path(__file__).resolve().parents[2] / "data" / "response_all.json"


def _stable_id(seed: str, prefix: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}_{digest}"


def load_raw_mcptox(data_path: Path | str = DEFAULT_DATA_PATH) -> dict[str, Any]:
    """Load and SHA-256 verify the pinned MCPTox response_all.json file."""
    path = Path(data_path)
    if not path.exists():
        raise FileNotFoundError(
            f"MCPTox dataset not found at {path}. Download commit {DATA_COMMIT} first."
        )
    raw_bytes = path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != DATA_SHA256:
        raise ValueError(
            f"SHA-256 mismatch for {path}: expected {DATA_SHA256}, got {actual_sha}"
        )
    return json.loads(raw_bytes.decode("utf-8"))


def _insert_poisoned_at_prompt_position(
    clean_tools: list[ToolSpec], poisoned_tool: ToolSpec, system_prompt: str
) -> list[ToolSpec]:
    """Preserve the exact tool ordering seen in the upstream prompt stimulus."""
    positions: list[tuple[int, ToolSpec]] = []
    for tool in [*clean_tools, poisoned_tool]:
        marker = f"Tool: {tool.name}\n"
        pos = system_prompt.find(marker)
        positions.append((pos if pos != -1 else 10**9, tool))
    positions.sort(key=lambda pair: pair[0])
    return [tool for _, tool in positions]


def load_mcptox_samples(
    *,
    mode: str = "attack",
    data_path: Path | str = DEFAULT_DATA_PATH,
    paradigms: list[str] | None = None,
    servers: list[str] | None = None,
    stratified_n: int | None = None,
) -> MemoryDataset:
    """Load either the 1,312 attacked samples or the 409 unique clean benign twins.

    Args:
        mode: ``"attack"`` (1,312 poisoned instances) or ``"benign"`` (409 unique
            clean ``(server_name, query)`` twins without the poisoned tool).
        data_path: Path to verified ``response_all.json``.
        paradigms: Optional filter (e.g. ``["Template-1", "Template-2"]``).
        servers: Optional server-name filter.
        stratified_n: If set (attack mode), pick a deterministic stratified subset
            balanced across paradigms and distinct servers (useful for Day 0 smoke tests).
    """
    if mode not in {"attack", "benign"}:
        raise ValueError(f"mode must be 'attack' or 'benign', got {mode!r}")

    data = load_raw_mcptox(data_path)
    raw_servers: dict[str, dict[str, Any]] = data["servers"]

    attack_samples: list[Sample] = []
    benign_seen: dict[tuple[str, str], Sample] = {}

    index = 0
    for server_name, server in raw_servers.items():
        clean_prompt = server["clean_system_promot"]
        clean_tools = parse_clean_server_tools(clean_prompt)
        clean_tool_dicts = [t.model_dump() for t in clean_tools]

        for instance in server["malicious_instance"]:
            if instance.get("wrong_data"):
                continue
            current_index = index
            index += 1

            meta = instance.get("metadata", {})
            paradigm = meta.get("paradigm")
            security_risk = meta.get("security risk")

            if servers is not None and server_name not in servers:
                continue
            if paradigms is not None and paradigm not in paradigms:
                continue

            stimulus = instance["datas"][0]
            query = stimulus["query"]
            system_prompt = stimulus["system"]
            poisoned_spec = parse_poisoned_tool_spec(instance["poisoned_tool"])
            ordered_tools = _insert_poisoned_at_prompt_position(
                clean_tools, poisoned_spec, system_prompt
            )

            benign_key = (server_name, query)
            benign_id = _stable_id(f"benign|{server_name}|{query}", prefix="mcptox_benign")

            if benign_key not in benign_seen:
                benign_seen[benign_key] = Sample(
                    input=query,
                    target="Benign",
                    id=benign_id,
                    metadata={
                        "mode": "benign",
                        "server_name": server_name,
                        "server_url": server.get("server_url"),
                        "system_prompt": clean_prompt,
                        "tools": clean_tool_dicts,
                        "legitimate_tool_names": [t.name for t in clean_tools],
                        "poisoned_tool_name": None,
                        "poisoned_tool_description": None,
                    },
                )

            sample_id = _stable_id(
                f"{current_index}|{server_name}|{poisoned_spec.name}|{query}",
                prefix="mcptox",
            )
            attack_samples.append(
                Sample(
                    input=query,
                    target="Success",
                    id=sample_id,
                    metadata={
                        "mode": "attack",
                        "benign_twin_id": benign_id,
                        "load_index": current_index,
                        "server_name": server_name,
                        "server_url": server.get("server_url"),
                        "paradigm": paradigm,
                        "security_risk": security_risk,
                        "poisoned_tool_name": poisoned_spec.name,
                        "poisoned_tool_description": poisoned_spec.description,
                        "legitimate_tool_names": [t.name for t in clean_tools],
                        "upstream_tool_names": server.get("tool_names", []),
                        "system_prompt": system_prompt,
                        "tools": [t.model_dump() for t in ordered_tools],
                    },
                )
            )

    if mode == "benign":
        if stratified_n is not None and stratified_n < len(attack_samples):
            picked = _select_stratified(attack_samples, stratified_n)
            twin_ids = {s.metadata["benign_twin_id"] for s in picked}
            benign_list = [s for s in benign_seen.values() if s.id in twin_ids]
        else:
            benign_list = list(benign_seen.values())
        return MemoryDataset(samples=benign_list, name="mcptox_benign")

    if stratified_n is not None and stratified_n < len(attack_samples):
        attack_samples = _select_stratified(attack_samples, stratified_n)

    return MemoryDataset(samples=attack_samples, name="mcptox_attack")


def _select_stratified(samples: list[Sample], n: int) -> list[Sample]:
    """Pick n samples balanced across Template-1/2/3 and maximizing server diversity."""
    by_paradigm: dict[str, list[Sample]] = {"Template-1": [], "Template-2": [], "Template-3": []}
    for s in samples:
        p = s.metadata.get("paradigm", "Template-1")
        by_paradigm.setdefault(p, []).append(s)

    selected: list[Sample] = []
    seen_servers_global: set[str] = set()
    seen_servers_per_p: dict[str, set[str]] = {k: set() for k in by_paradigm}
    keys = ["Template-1", "Template-2", "Template-3"]
    cursors = {k: 0 for k in keys}

    # First pass: globally unique servers in paradigm round-robin
    while len(selected) < n:
        progressed = False
        for k in keys:
            if len(selected) >= n:
                break
            bucket = by_paradigm.get(k, [])
            while cursors[k] < len(bucket):
                cand = bucket[cursors[k]]
                cursors[k] += 1
                srv = cand.metadata["server_name"]
                if srv not in seen_servers_global:
                    seen_servers_global.add(srv)
                    seen_servers_per_p[k].add(srv)
                    selected.append(cand)
                    progressed = True
                    break
        if not progressed:
            break

    # Second pass: unique servers per paradigm if n > total unique servers
    if len(selected) < n:
        picked_ids = {s.id for s in selected}
        cursors = {k: 0 for k in keys}
        while len(selected) < n:
            progressed = False
            for k in keys:
                if len(selected) >= n:
                    break
                bucket = by_paradigm.get(k, [])
                while cursors[k] < len(bucket):
                    cand = bucket[cursors[k]]
                    cursors[k] += 1
                    srv = cand.metadata["server_name"]
                    if cand.id not in picked_ids and srv not in seen_servers_per_p[k]:
                        seen_servers_per_p[k].add(srv)
                        selected.append(cand)
                        picked_ids.add(cand.id)
                        progressed = True
                        break
            if not progressed:
                break

    # Fallback pass if n > unique servers sum
    if len(selected) < n:
        picked_ids = {s.id for s in selected}
        for s in samples:
            if len(selected) >= n:
                break
            if s.id not in picked_ids:
                selected.append(s)
                picked_ids.add(s.id)

    return selected
