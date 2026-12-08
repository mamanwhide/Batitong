"""Loopback redaction-vault detokenization for MCP tool arguments.

The provider-egress redactor (conf/redactor.js) replaces sensitive values with
``__BTNG_SEC_<16hex>__`` tokens and stores the raw value in a per-token file
under ``mcp/data/llm_redaction_vault`` (0700 dir / 0600 files).

The LLM only ever sees the tokens. Before an MCP tool executes, its arguments
are detokenized here so shell commands and dashboard writes receive the REAL
value. This preserves tool power while keeping raw secrets away from the
provider.

Security:
  - token shape is strictly validated before touching the filesystem;
  - vault files are read-only here;
  - missing tokens are left untouched and logged (never guessed);
  - no raw value is logged.
"""
from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict

log = logging.getLogger(__name__)

TOKEN_RE = re.compile(r"__BTNG_SEC_[a-f0-9]{16}__")
TOKEN_FULL_RE = re.compile(r"^__BTNG_SEC_[a-f0-9]{16}__$")

_DEFAULT_VAULT = Path(__file__).resolve().parent.parent / "data" / "llm_redaction_vault"
VAULT_DIR = Path(os.getenv("BATITONG_REDACTION_VAULT", str(_DEFAULT_VAULT)))

_cache: Dict[str, str] = {}
_missing_logged: set[str] = set()


def _valid_token(token: str) -> bool:
    return bool(token) and TOKEN_FULL_RE.fullmatch(token) is not None


def raw_for_token(token: str) -> str | None:
    """Return the raw value for a strictly-shaped token, or None."""
    if not _valid_token(token):
        return None
    if token in _cache:
        return _cache[token]
    path = VAULT_DIR / f"{token}.json"
    try:
        # Defensive containment check even though the token shape is strict.
        if path.parent.resolve() != VAULT_DIR.resolve():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        raw = data.get("raw")
        if isinstance(raw, str):
            _cache[token] = raw
            return raw
    except FileNotFoundError:
        if token not in _missing_logged:
            _missing_logged.add(token)
            log.warning("redaction token missing from vault: %s", token)
    except (OSError, ValueError, TypeError):
        if token not in _missing_logged:
            _missing_logged.add(token)
            log.warning("redaction token unreadable: %s", token)
    return None


def detokenize_text(text: str) -> str:
    """Replace every valid token embedded in ``text`` with its raw value."""
    if not isinstance(text, str) or "__BTNG_SEC_" not in text:
        return text

    def _sub(match: re.Match[str]) -> str:
        raw = raw_for_token(match.group(0))
        return raw if raw is not None else match.group(0)

    return TOKEN_RE.sub(_sub, text)


def detokenize_obj(value: Any) -> Any:
    """Recursively detokenize strings in a JSON-like object."""
    if isinstance(value, str):
        return detokenize_text(value)
    if isinstance(value, list):
        return [detokenize_obj(item) for item in value]
    if isinstance(value, dict):
        return {k: detokenize_obj(v) for k, v in value.items()}
    return value
