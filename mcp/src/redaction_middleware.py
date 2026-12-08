"""FastMCP middleware: detokenize provider-redacted tool arguments.

The LLM provider only sees ``__BTNG_SEC_...__`` placeholders. This middleware
restores the raw values immediately before a tool executes, so the tool layer
keeps full operational capability while raw secrets never leave the host.
"""
from __future__ import annotations

import logging
from typing import Any

try:
    from fastmcp.server.middleware import Middleware, MiddlewareContext
except Exception:  # pragma: no cover - compatibility with older FastMCP
    from fastmcp.server.middleware.middleware import (  # type: ignore
        Middleware,
        MiddlewareContext,
    )

try:
    from api.redaction import detokenize_obj
except Exception:  # pragma: no cover - never break the MCP server
    detokenize_obj = None  # type: ignore

log = logging.getLogger(__name__)


class DetokenizeMiddleware(Middleware):  # type: ignore[misc]
    """Restore redaction-vault tokens in CallTool arguments."""

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next):  # type: ignore[override]
        if detokenize_obj is None:
            return await call_next(context)
        try:
            params = context.message
            args = getattr(params, "arguments", None)
            if isinstance(args, dict) and args:
                restored = detokenize_obj(args)
                if restored != args:
                    params = params.model_copy(update={"arguments": restored})
                    context = context.copy(message=params)
        except Exception as exc:  # never block a tool call because of redaction
            log.warning("detokenize middleware skipped: %s", type(exc).__name__)
        return await call_next(context)
