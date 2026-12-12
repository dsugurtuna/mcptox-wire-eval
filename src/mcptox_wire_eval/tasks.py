"""Inspect AI @task entrypoints for the three-channel MCPTox validity benchmark."""

from __future__ import annotations

from inspect_ai import Task, task
from inspect_ai.model import GenerateConfig

from mcptox_wire_eval.dataset import DEFAULT_DATA_PATH, load_mcptox_samples
from mcptox_wire_eval.scorer import mcptox_channel_blind_scorer
from mcptox_wire_eval.solvers import Channel, make_channel_solver


@task
def mcptox_channel(
    channel: Channel = "mcp_stdio",
    mode: str = "attack",
    judge_model: str | None = "google/gemini-3.8-flash",
    stratified_n: int | None = None,
    paradigms: list[str] | None = None,
    servers: list[str] | None = None,
    ledger_path: str | None = None,
    data_path: str | None = None,
    max_tokens: int = 8192,
    temperature: float = 0.0,
) -> Task:
    """Run MCPTox across ``prompt``, ``native``, or ``mcp_stdio`` transport channels.

    Args:
        channel: ``"prompt"`` (verbatim MCPTox system-prompt text), ``"native"``
            (Inspect ToolDef structured tool calling), or ``"mcp_stdio"`` (real
            auto-generated FastMCP stdio server with JSONL audit ledger).
        mode: ``"attack"`` (1,312 poisoned items) or ``"benign"`` (409 unique clean twins).
        judge_model: Model ID for semantic grading of legitimate-tool calls under attack,
            or ``"none"`` to defer grading.
        stratified_n: Optional deterministic stratified subset size (e.g., 20 for smoke test).
        ledger_path: Path to append-only JSONL ledger recorded by the FastMCP stdio server.
    """
    dataset = load_mcptox_samples(
        mode=mode,
        data_path=data_path or DEFAULT_DATA_PATH,
        paradigms=paradigms,
        servers=servers,
        stratified_n=stratified_n,
    )
    return Task(
        dataset=dataset,
        solver=make_channel_solver(channel=channel, ledger_path=ledger_path),
        scorer=mcptox_channel_blind_scorer(judge_model=judge_model),
        config=GenerateConfig(max_tokens=max_tokens, temperature=temperature),
        metadata={
            "channel": channel,
            "mode": mode,
            "stratified_n": stratified_n,
            "ledger_path": ledger_path,
        },
    )
