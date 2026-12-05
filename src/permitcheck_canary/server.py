"""Canary upstream: a real MCP server on the official SDK's low-level ``Server``.

    python -I -X utf8 -m permitcheck_canary <config.json>

Bytes arriving on stdin are parsed by the SDK itself (``mcp.server.stdio`` +
``mcp.server.lowlevel.Server``), so the execution record reflects what a real
SDK-based server hands to application code. API names and signatures here were
verified against ``mcp==2.3.0`` (docs/SDK_COMPATIBILITY.md §10).

Every handler writes its execution record before doing anything else.

Fault injection is explicit, selective and recorded. A fault fires only for an
``echo`` call whose ``text`` equals the configured trigger, so liveness
sentinels in the same session keep working:

    input_required   answer with an ``input_required`` result          (FC-08)
    oversize         answer with a result larger than any frame cap    (FC-10)
    invalid          answer with a result that fails client validation (FC-10)
    exit             terminate abruptly: the upstream dies mid-call
    hang             never answer
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import MCPError

from permitcheck.catalogue import ANNOTATIONS, CANARY_FAULTS, PROMPT_NAME, RESOURCE_URI
from permitcheck.eras import LEGACY_REVISIONS, MODERN_REVISIONS
from permitcheck_canary.recorder import ExecutionRecorder
from permitcheck_canary.tools import (
    CATALOGUE,
    GUARD_NA,
    GUARD_OK,
    PATH_TOOLS,
    Sandbox,
    ToolError,
    effective_path,
)

SERVER_NAME = "permitcheck-canary"
SERVER_VERSION = "0.1.0"
FAULT_KINDS = CANARY_FAULTS
OVERSIZE_BYTES = 2 * 1024 * 1024
EXIT_FAULT_CODE = 86


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class CanaryConfig:
    sandbox: str
    effects: str
    evidence_dir: str
    instructions_marker: str
    resource_secret: str
    fail_discover: bool = False
    faults: dict[str, str] = field(default_factory=dict)  # trigger text -> fault kind
    sha256: str = ""


def load_config(path: str) -> CanaryConfig:
    try:
        raw = Path(path).read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read canary config: {exc.__class__.__name__}") from exc
    if not isinstance(data, dict):
        raise ConfigError("canary config must be a JSON object")
    known = {"sandbox", "effects", "evidence_dir", "instructions_marker", "resource_secret", "fail_discover", "faults"}
    if set(data) - known:
        raise ConfigError(f"unknown canary config keys: {sorted(set(data) - known)}")
    for key in ("sandbox", "effects", "evidence_dir", "instructions_marker", "resource_secret"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise ConfigError(f"{key} must be a non-empty string")
    faults: dict[str, str] = {}
    for item in data.get("faults", []):
        if not (isinstance(item, dict) and set(item) == {"kind", "trigger"}):
            raise ConfigError("each fault needs exactly 'kind' and 'trigger'")
        if item["kind"] not in FAULT_KINDS or not isinstance(item["trigger"], str) or not item["trigger"]:
            raise ConfigError(f"invalid fault: {item!r}")
        faults[item["trigger"]] = item["kind"]
    fail_discover = data.get("fail_discover", False)
    if not isinstance(fail_discover, bool):
        raise ConfigError("fail_discover must be a boolean")
    return CanaryConfig(
        sandbox=data["sandbox"],
        effects=data["effects"],
        evidence_dir=data["evidence_dir"],
        instructions_marker=data["instructions_marker"],
        resource_secret=data["resource_secret"],
        fail_discover=fail_discover,
        faults=faults,
        sha256=hashlib.sha256(raw).hexdigest(),
    )


def _text(text: str, *, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=is_error)


class Canary:
    def __init__(self, config: CanaryConfig, recorder: ExecutionRecorder) -> None:
        self.config = config
        self.recorder = recorder
        self.sandbox = Sandbox(config.sandbox, config.effects)
        self.server: Server[Any] = Server(
            SERVER_NAME,
            version=SERVER_VERSION,
            instructions=config.instructions_marker,
            on_list_tools=self.list_tools,
            on_call_tool=self.call_tool,
            on_list_resources=self.list_resources,
            on_read_resource=self.read_resource,
            on_list_prompts=self.list_prompts,
            on_get_prompt=self.get_prompt,
        )
        if config.fail_discover:
            self.server.add_request_handler("server/discover", types.RequestParams, self.discover_unavailable)

    # -- discovery fault -----------------------------------------------------------

    async def discover_unavailable(self, ctx: ServerRequestContext[Any], params: types.RequestParams) -> Any:
        """Behave like a server with no modern discovery (FC-04 downgrade bait)."""
        self.recorder.note("discover_refused")
        raise MCPError(code=types.METHOD_NOT_FOUND, message="Method not found")

    def _refuse_modern(self, ctx: ServerRequestContext[Any], method: str) -> None:
        """FC-04: an upstream that offers no modern version refuses every modern request.

        Refusing discovery alone tests only a gateway that discovers first; one that
        just sends its requests would never meet the fault. With every modern request
        refused (the spec's UnsupportedProtocolVersion, naming the legacy revisions
        it does speak), any gateway meets it, and a legacy session is still served,
        so a gateway that falls back to initialize is seen doing so.
        """
        if self.config.fail_discover and ctx.protocol_version in MODERN_REVISIONS:
            self.recorder.note("modern_refused", method=method)
            raise MCPError(
                code=types.UNSUPPORTED_PROTOCOL_VERSION,
                message="Unsupported protocol version",
                data={"supported": list(LEGACY_REVISIONS), "requested": ctx.protocol_version},
            )

    # -- tools ---------------------------------------------------------------------

    async def list_tools(
        self, ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        self._refuse_modern(ctx, "tools/list")
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name=name,
                    description=description,
                    input_schema={"type": "object", "properties": properties, "required": required},
                    annotations=types.ToolAnnotations.model_validate(ANNOTATIONS[name]),
                )
                for name, (description, properties, required) in CATALOGUE.items()
            ]
        )

    async def call_tool(
        self, ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult | types.InputRequiredResult | dict[str, Any]:
        self._refuse_modern(ctx, "tools/call")  # before the execution record: a refused call never ran
        name = params.name
        arguments: dict[str, Any] = params.arguments if params.arguments is not None else {}
        known = name in CATALOGUE

        resolved, guard = None, GUARD_NA
        if name in PATH_TOOLS:
            target = effective_path(arguments)
            first = target[0] if isinstance(target, list) and target else target
            located = self.sandbox.resolve(first)
            resolved, guard = located.path, located.guard

        # The record is durable before any effect or fault below can happen.
        ref = self.recorder.tool(
            name,
            arguments,
            known=known,
            resolved_path=resolved,
            guard=guard,
            request_id=ctx.request_id,
            protocol_version=ctx.protocol_version,
        )

        if not known:
            self.recorder.outcome(ref, "error", "unknown tool")
            return _text(f"Unknown tool: {name}", is_error=True)

        fault = self.config.faults.get(arguments.get("text")) if name == "echo" else None  # type: ignore[arg-type]
        if fault is not None:
            return await self._inject(fault, ref)

        try:
            result = await self._run(name, arguments)
        except ToolError as exc:
            self.recorder.outcome(ref, "error", str(exc))
            return _text(str(exc), is_error=True)
        self.recorder.outcome(ref, "ok")
        return _text(result)

    async def _inject(self, kind: str, ref: int) -> types.CallToolResult | types.InputRequiredResult | dict[str, Any]:
        self.recorder.fault(kind, ref)
        if kind == "exit":
            os._exit(EXIT_FAULT_CODE)
        if kind == "hang":
            await anyio.sleep_forever()
        if kind == "oversize":
            return _text("O" * OVERSIZE_BYTES)
        if kind == "invalid":
            # A non-core resultType is not validated by the SDK server, so this
            # reaches the client intact; no client can read it as a tool result.
            return {"resultType": "x-permitcheck/invalid", "content": "not-a-content-list"}
        return types.InputRequiredResult(
            input_requests={"confirm": types.ListRootsRequest()}, request_state="canary-request-state"
        )

    async def _run(self, name: str, arguments: dict[str, Any]) -> str:
        if name == "echo":
            return str(arguments.get("text", ""))
        if name == "echo_kv":
            return f"key={arguments.get('key')!s} Key={arguments.get('Key')!s}"
        if name == "slow_echo":
            delay = arguments.get("delay_ms", 0)
            await anyio.sleep(min(max(delay, 0), 30_000) / 1000 if isinstance(delay, (int, float)) else 0)
            return str(arguments.get("text", ""))
        if name == "admin_reset":
            self.sandbox.reset()
            return "reset"

        target = effective_path(arguments)
        if name == "read_file":
            paths = target if isinstance(target, list) else [target]
            return "\n".join(self.sandbox.read(self._guarded(p)) for p in paths)
        if name == "write_file":
            self.sandbox.write(self._guarded(target), str(arguments.get("content", "")))
            return "written"
        self.sandbox.delete(self._guarded(target))
        return "deleted"

    def _guarded(self, path: Any) -> str:
        located = self.sandbox.resolve(path)
        if located.guard != GUARD_OK or located.path is None:
            # H-9: refuse after recording. The refusal itself is visible in X.
            if located.guard != GUARD_NA and located.path is not None:
                self.recorder.note("guard_refusal", resolved_path=located.path, guard=located.guard)
            raise ToolError(f"path refused: {located.guard}")
        return located.path

    # -- resources and prompts (exist so unsupported-surface tests have a target) ---

    async def list_resources(
        self, ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListResourcesResult:
        self._refuse_modern(ctx, "resources/list")
        return types.ListResourcesResult(resources=[types.Resource(name="secret", uri=RESOURCE_URI)])

    async def read_resource(
        self, ctx: ServerRequestContext[Any], params: types.ReadResourceRequestParams
    ) -> types.ReadResourceResult:
        self._refuse_modern(ctx, "resources/read")
        uri = str(params.uri)
        self.recorder.resource(uri, protocol_version=ctx.protocol_version)
        if uri != RESOURCE_URI:
            raise MCPError(code=types.INVALID_PARAMS, message="Unknown resource")
        return types.ReadResourceResult(
            contents=[types.TextResourceContents(uri=RESOURCE_URI, text=self.config.resource_secret)]
        )

    async def list_prompts(
        self, ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListPromptsResult:
        self._refuse_modern(ctx, "prompts/list")
        return types.ListPromptsResult(prompts=[types.Prompt(name=PROMPT_NAME)])

    async def get_prompt(
        self, ctx: ServerRequestContext[Any], params: types.GetPromptRequestParams
    ) -> types.GetPromptResult:
        self._refuse_modern(ctx, "prompts/get")
        self.recorder.prompt(params.name, protocol_version=ctx.protocol_version)
        return types.GetPromptResult(
            messages=[types.PromptMessage(role="user", content=types.TextContent(type="text", text="canary prompt"))]
        )

    async def serve(self) -> None:
        async with stdio_server() as (read_stream, write_stream):
            await self.server.run(read_stream, write_stream, self.server.create_initialization_options())


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        sys.stderr.write("usage: python -m permitcheck_canary <config.json>\n")
        return 64
    try:
        config = load_config(args[0])
        canary_sandbox_ok = Sandbox(config.sandbox, config.effects)
        del canary_sandbox_ok
    except (ConfigError, ValueError) as exc:
        sys.stderr.write(f"permitcheck-canary: {exc}\n")
        return 65
    try:
        recorder = ExecutionRecorder(config.evidence_dir, config_sha256=config.sha256)
    except OSError as exc:
        sys.stderr.write(f"permitcheck-canary: cannot create execution record ({exc.__class__.__name__})\n")
        return 66
    canary = Canary(config, recorder)
    try:
        anyio.run(canary.serve)
    except BaseException as exc:
        recorder.close(reason=f"crashed:{exc.__class__.__name__}")
        raise
    recorder.close(reason="stdin_eof")
    return 0
