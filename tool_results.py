"""Structured MCP results while preserving the Python helpers' text interface."""

import inspect
import json
from functools import wraps
from typing import TYPE_CHECKING, Any, Callable, ParamSpec, TypeVar

from mcp.types import CallToolResult, TextContent

from audit import AuditWriteError

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP

P = ParamSpec("P")
R = TypeVar("R")


class ToolFailure(str):
    """A legacy-compatible message with machine-readable failure information."""

    error: dict[str, Any]

    def __new__(
        cls,
        message: str,
        *,
        code: str,
        next_action: str,
        retryable: bool = False,
        execution_state: str = "not_started",
    ) -> "ToolFailure":
        value = super().__new__(cls, message)
        value.error = {
            "code": code,
            "message": message,
            "next_action": next_action,
            "retryable": retryable,
            "execution_state": execution_state,
        }
        return value


def result_payload(value: Any) -> dict[str, Any]:
    if isinstance(value, ToolFailure):
        return {"ok": False, "error": value.error}
    return {"ok": True, "data": value}


class DeviceResults(dict[str, Any]):
    """Per-device outputs keyed by device name.

    A distinct type so a device named "error" cannot be mistaken for the
    {"error": ToolFailure} shape that reports failure of the whole call.
    """


def _group_payload(outputs: DeviceResults) -> dict[str, Any]:
    """Wrap each device's result separately and summarize the outcomes."""
    items = {name: result_payload(output) for name, output in outputs.items()}
    succeeded = sum(item["ok"] for item in items.values())
    return {
        "ok": succeeded == len(items),
        "data": items,
        "summary": {
            "total": len(items),
            "succeeded": succeeded,
            "failed": len(items) - succeeded,
        },
    }


def structured_tool(
    mcp: "FastMCP", *, json_string: bool = False
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Register a structured MCP adapter, retaining the original Python helper.

    json_string: the helper returns a JSON document as text; decode it.
    A DeviceResults return value has each device's entry wrapped separately.
    """

    def register(func: Callable[P, R]) -> Callable[P, R]:
        @wraps(func)
        def adapter(*args: P.args, **kwargs: P.kwargs) -> CallToolResult:
            try:
                value: Any = func(*args, **kwargs)
            except AuditWriteError as exc:
                value = ToolFailure(
                    "Audit log write failed; the operation was stopped.",
                    code="AUDIT_WRITE_FAILED",
                    next_action="Restore audit logging. If execution_state is unknown, inspect device state before repeating the operation.",
                    execution_state=exc.execution_state,
                )
            # Helpers annotated to return a dict report failure as {"error": ...}.
            if (
                isinstance(value, dict)
                and not isinstance(value, DeviceResults)
                and isinstance(value.get("error"), ToolFailure)
            ):
                value = value["error"]

            if isinstance(value, ToolFailure):
                payload = result_payload(value)
            elif isinstance(value, DeviceResults):
                payload = _group_payload(value)
            elif json_string:
                payload = result_payload(json.loads(value))
            else:
                payload = result_payload(value)
            return CallToolResult(
                content=[TextContent(type="text", text=json.dumps(payload))],
                structuredContent=payload,
                isError=not payload["ok"],
            )

        # FastMCP inspects the original arguments but must see the adapter's
        # CallToolResult return type rather than the legacy helper's annotation.
        signature = inspect.signature(func).replace(return_annotation=CallToolResult)
        setattr(adapter, "__signature__", signature)
        adapter.__doc__ = (
            (func.__doc__ or "")
            + "\nMCP results use an ok/data or ok/error envelope. Errors include code, next_action, retryable, and execution_state. Configuration failures require inspecting device state before retrying."
        )
        mcp.tool()(adapter)
        return func

    return register
