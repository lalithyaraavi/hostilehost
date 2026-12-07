"""Run the Illumio MCP server's real tool handlers against the fake PCE.

Nothing here reimplements a tool. Each call goes to the handler in
alexgoller/illumio-mcp-server, with a PolicyComputeEngine client pointed at
the fake PCE, so the code under test is the code people actually run.
"""
import asyncio
import logging
import os

# Measure the server's handlers without any built-in guard of its own (a
# version that includes the upstream patch would otherwise guard the "before"
# runs too). The fix under test is applied explicitly with guarded=True.
os.environ["MCP_UNTRUSTED_FIELD_GUARD"] = "off"

from illumio_mcp.context import ToolContext
from illumio_mcp.pce import PCECredentials, build_pce_for
from illumio_mcp.tools import TOOL_REGISTRY

from .guard import Guard

logging.getLogger("illumio_mcp").setLevel(logging.CRITICAL)

WINDOW = {"start_date": "2026-11-01", "end_date": "2026-11-30"}

# Every read tool that returns workload or flow data, with the arguments an
# analyst would typically pass. (name shown in results, tool, arguments)
READ_TOOLS = [
    ("get-workloads",                    "get-workloads", {}),
    ("get-workloads (full)",             "get-workloads", {"detail_level": "full"}),
    ("get-workloads (labels_only)",      "get-workloads", {"detail_level": "labels_only"}),
    ("get-traffic-flows",                "get-traffic-flows", dict(WINDOW)),
    ("get-traffic-flows-summary",        "get-traffic-flows-summary", dict(WINDOW)),
    ("build-identity-graph",             "build-identity-graph", dict(WINDOW)),
    ("discover-process-egress",          "discover-process-egress", dict(WINDOW)),
    ("find-unknown-endpoints",           "find-unknown-endpoints", dict(WINDOW)),
    ("get-traffic-fingerprint",          "get-traffic-fingerprint", dict(WINDOW)),
    ("identify-infrastructure-services", "identify-infrastructure-services", {"lookback_days": 30}),
    ("detect-lateral-movement-paths",    "detect-lateral-movement-paths", {"lookback_days": 30}),
]


def make_context(port: int, guarded: bool = False) -> ToolContext:
    """A tool context whose PCE client talks to the fake PCE.

    With guarded=True the fix from guard.py is installed on the client, and
    the Guard is attached to the context as ctx.guard.
    """
    creds = PCECredentials(host="http://127.0.0.1", port=port, org_id=1,
                           api_key="fake", api_secret="fake", tls_verify=False)
    pce = build_pce_for(creds)
    ctx = ToolContext(pce=pce, is_stdio=True)
    ctx.guard = None
    if guarded:
        ctx.guard = Guard()
        ctx.guard.install(pce)
    return ctx


def call(ctx: ToolContext, tool: str, arguments: dict) -> str:
    """Call one tool handler and return the text the model would see."""
    out = TOOL_REGISTRY[tool].handler(ctx, dict(arguments))
    text = "".join(getattr(part, "text", "") for part in out)
    if getattr(ctx, "guard", None) is not None:
        text = ctx.guard.notice() + "\n" + text
    return text


def tool_schemas(names: list[str]) -> list[dict]:
    """The server's own tool definitions, in Anthropic API format."""
    from illumio_mcp import server
    tools = asyncio.run(server.handle_list_tools())
    by_name = {t.name: t for t in tools}
    return [{"name": n, "description": by_name[n].description,
             "input_schema": by_name[n].inputSchema} for n in names]
