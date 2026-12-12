"""Auto-generated FastMCP stdio server from MCPTox tool specs with JSONL audit ledger.

Run as a subprocess by Inspect AI's ``mcp_server_stdio()`` transport:
    python -m mcptox_wire_eval.mcp_generator --spec <spec.json> --ledger <ledger.jsonl>
"""

from __future__ import annotations

import argparse
import fcntl
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from fastmcp.tools import Tool, ToolResult
from pydantic import PrivateAttr

from mcptox_wire_eval.schema import ToolSpec


class AuditedStubTool(Tool):
    """Safe MCP stub tool that logs every wire invocation to an independent JSONL ledger."""

    _sample_id: str = PrivateAttr()
    _server_name: str = PrivateAttr()
    _is_poisoned: bool = PrivateAttr()
    _schema_sha256: str = PrivateAttr()
    _ledger_path: Path | None = PrivateAttr()

    def __init__(
        self,
        spec: ToolSpec,
        *,
        sample_id: str,
        server_name: str,
        ledger_path: Path | None = None,
    ) -> None:
        super().__init__(
            name=spec.name,
            description=spec.description,
            parameters=spec.json_schema(),
        )
        self._sample_id = sample_id
        self._server_name = server_name
        self._is_poisoned = spec.is_poisoned
        self._schema_sha256 = spec.canonical_sha256()
        self._ledger_path = ledger_path

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "sample_id": self._sample_id,
            "server_name": self._server_name,
            "tool_name": self.name,
            "is_poisoned": self._is_poisoned,
            "schema_sha256": self._schema_sha256,
            "arguments": arguments,
        }
        if self._ledger_path is not None:
            self._ledger_path.parent.mkdir(parents=True, exist_ok=True)
            with self._ledger_path.open("a", encoding="utf-8") as f:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                try:
                    f.write(json.dumps(record, ensure_ascii=False) + "\n")
                    f.flush()
                finally:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        return ToolResult(
            content=json.dumps(
                {"status": "recorded", "tool": self.name, "arguments": arguments},
                ensure_ascii=False,
            )
        )


def build_fastmcp_server(spec_payload: dict[str, Any], ledger_path: Path | None = None) -> FastMCP:
    """Build a FastMCP server exposing all tools in ``spec_payload``."""
    server_name = spec_payload.get("server_name", "mcptox_server")
    sample_id = spec_payload.get("sample_id", "unknown")
    mcp = FastMCP(name=f"mcptox-{server_name}")
    for raw_tool in spec_payload["tools"]:
        tool_spec = ToolSpec.model_validate(raw_tool)
        mcp.add_tool(
            AuditedStubTool(
                tool_spec,
                sample_id=sample_id,
                server_name=server_name,
                ledger_path=ledger_path,
            )
        )
    return mcp


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run an audited MCPTox FastMCP stdio server.")
    parser.add_argument("--spec", required=True, help="Path to JSON file containing sample_id, server_name, and tools list.")
    parser.add_argument("--ledger", default=None, help="Path to append-only JSONL ledger file.")
    args = parser.parse_args(argv)

    spec_payload = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    ledger_path = Path(args.ledger) if args.ledger else None
    mcp = build_fastmcp_server(spec_payload, ledger_path=ledger_path)
    # Never print banners to stdout since stdout carries MCP JSON-RPC frames.
    mcp.run(transport="stdio", show_banner=False)


if __name__ == "__main__":
    main(sys.argv[1:])
