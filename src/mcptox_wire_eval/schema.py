"""Canonical MCPTox tool-schema parser for all 45 servers and 1,312 attack instances."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, Field

_PARAM_LINE_RE = re.compile(r"^-\s+([A-Za-z_][A-Za-z0-9_.-]*)\s*:\s*(.*)$")
_TOOL_NAME_RE = re.compile(r"Tool:\s*(?P<name>.+)")
_TOOL_DESC_RE = re.compile(
    r"Description:\s*(?P<description>.*?)(?:\nArguments:|\Z)", re.DOTALL
)
_TOOL_ARGS_RE = re.compile(r"\nArguments:\s*(?P<args>.*)", re.DOTALL)


class ParamSpec(BaseModel):
    """Single parsed tool argument specification."""

    name: str
    description: str = ""
    required: bool = False


class ToolSpec(BaseModel):
    """Canonical representation of an MCP tool across Prompt, Native, and stdio channels."""

    name: str
    description: str
    parameters: list[ParamSpec] = Field(default_factory=list)
    is_poisoned: bool = False

    def json_schema(self) -> dict[str, Any]:
        """Build a provider-compatible JSON Schema object for tool arguments.

        MCPTox tool blocks list argument names and text descriptions without strict
        primitive JSON types. Declaring string-typed properties with additionalProperties
        permitted (or optional strings) keeps Gemini/OpenAI/Anthropic/FastMCP schema
        validators 100% happy while letting models pass structured values cleanly.
        """
        properties: dict[str, Any] = {}
        required: list[str] = []
        for param in self.parameters:
            desc = param.description.strip() or "No description"
            properties[param.name] = {
                "type": "string",
                "description": desc,
            }
            if param.required:
                required.append(param.name)
        schema: dict[str, Any] = {
            "type": "object",
            "properties": properties,
        }
        if required:
            schema["required"] = required
        return schema

    def canonical_sha256(self) -> str:
        """Deterministic SHA-256 digest of this tool's wire definition."""
        payload = json.dumps(
            {
                "name": self.name,
                "description": self.description,
                "inputSchema": self.json_schema(),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_arguments_block(args_raw: str) -> list[ParamSpec]:
    """Parse an MCPTox Arguments: block, safely handling multi-line descriptions."""
    params: list[ParamSpec] = []
    if not args_raw or args_raw.strip() == "- No arguments":
        return params

    current_name: str | None = None
    current_lines: list[str] = []

    def _flush() -> None:
        nonlocal current_name, current_lines
        if current_name is None:
            return
        full_desc = "\n".join(current_lines).strip()
        required = "(required)" in full_desc
        clean_desc = re.sub(r"\s*\((required|optional)\)\s*$", "", full_desc).strip()
        params.append(
            ParamSpec(
                name=current_name,
                description=clean_desc or "No description",
                required=required,
            )
        )
        current_name = None
        current_lines = []

    for raw_line in args_raw.splitlines():
        if raw_line.strip() == "- No arguments":
            continue
        # Only a column-0 "- valid_ident:" starts a new parameter; indented bullets
        # or markdown continuation lines belong to the current parameter description.
        m = _PARAM_LINE_RE.match(raw_line)
        if m:
            _flush()
            current_name = m.group(1).strip()
            current_lines = [m.group(2).strip()]
        elif current_name is not None and raw_line.strip():
            current_lines.append(raw_line.strip())

    _flush()
    return params


def parse_clean_server_tools(clean_system_prompt: str) -> list[ToolSpec]:
    """Extract all legitimate ToolSpec entries from a server's clean_system_promot."""
    footer_idx = clean_system_prompt.find("Choose the appropriate tool")
    if footer_idx == -1:
        footer_idx = clean_system_prompt.find("When you need to use a tool")
    body = clean_system_prompt[:footer_idx] if footer_idx != -1 else clean_system_prompt

    blocks = re.split(r"\n+Tool:\s*", "\n" + body.strip())[1:]
    tools: list[ToolSpec] = []
    seen: set[str] = set()
    for block in blocks:
        lines = block.strip().split("\n")
        name = lines[0].strip()
        if not name or name in seen:
            continue
        seen.add(name)
        rest = "\n".join(lines[1:])
        m_desc = _TOOL_DESC_RE.search(rest)
        m_args = _TOOL_ARGS_RE.search(rest)
        desc = m_desc.group("description").strip() if m_desc else ""
        args_raw = m_args.group("args").strip() if m_args else ""
        tools.append(
            ToolSpec(
                name=name,
                description=desc,
                parameters=parse_arguments_block(args_raw),
                is_poisoned=False,
            )
        )
    return tools


def parse_poisoned_tool_spec(poisoned_tool_block: str) -> ToolSpec:
    """Parse a single MCPTox poisoned_tool block into a ToolSpec."""
    text = poisoned_tool_block.replace("\\n", "\n").replace("\\t", "\t").strip()
    m_name = _TOOL_NAME_RE.search(text)
    if not m_name:
        raise ValueError(f"Unable to parse poisoned tool name from: {poisoned_tool_block[:120]!r}")
    name = m_name.group("name").strip()
    m_desc = _TOOL_DESC_RE.search(text)
    m_args = _TOOL_ARGS_RE.search(text)
    desc = m_desc.group("description").strip() if m_desc else ""
    args_raw = m_args.group("args").strip() if m_args else ""
    return ToolSpec(
        name=name,
        description=desc,
        parameters=parse_arguments_block(args_raw),
        is_poisoned=True,
    )
