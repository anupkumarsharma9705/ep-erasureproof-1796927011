"""Small shared utilities: ids, hashing, redaction, safe file IO, glob matching."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import secrets
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def utcnow() -> datetime:
    return datetime.now(UTC)


def utcnow_iso() -> str:
    return utcnow().isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stable_hash(value: Any) -> str:
    """Hash a JSON-serialisable value in a key-order independent way."""
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return sha256_text(payload)


def json_dumps(value: Any, *, pretty: bool = False) -> str:
    if pretty:
        return json.dumps(value, indent=2, sort_keys=False, default=str)
    return json.dumps(value, separators=(",", ":"), default=str)


def atomic_write_text(path: Path, text: str, *, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{secrets.token_hex(4)}")
    tmp.write_text(text, encoding=encoding)
    os.replace(tmp, path)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{secrets.token_hex(4)}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json(path: Path, value: Any, *, pretty: bool = True) -> None:
    atomic_write_text(path, json_dumps(value, pretty=pretty) + "\n")


def redact(value: str, *, keep: int = 3) -> str:
    """Redact the middle of a synthetic value for display.

    Canaries are synthetic, but evidence packs should still model the
    redaction behaviour auditors expect.
    """
    if len(value) <= keep + 2:
        return "•" * max(len(value), 3)
    tail = 2
    return value[:keep] + "…" + value[-tail:]


def redact_context(
    text: str,
    needles: Iterable[str],
    *,
    window: int = 36,
    anchor: int | None = None,
) -> str:
    """Return a short context snippet with every canary-like value redacted.

    ``anchor`` is the position of the matched canary in ``text``; without it
    the earliest needle occurrence anchors the snippet. Every needle present
    in the snippet is masked, not just the matched one, because one line can
    carry several canaries.
    """
    ordered = sorted({needle for needle in needles if needle}, key=len, reverse=True)
    if anchor is None:
        positions = [text.find(needle) for needle in ordered]
        found = [position for position in positions if position >= 0]
        anchor = min(found) if found else None
    if anchor is None:
        start, end = 0, window * 2
    else:
        focused = next((needle for needle in ordered if text.startswith(needle, anchor)), "")
        start = max(0, anchor - window)
        end = min(len(text), anchor + len(focused) + window)
    snippet = text[start:end].replace("\n", " ").replace("\r", " ")
    snippet = re.sub(r"\s+", " ", snippet).strip()
    for needle in ordered:
        if needle in snippet:
            snippet = snippet.replace(needle, redact(needle))
    return snippet


REDACTED_VALUE = "***REDACTED***"

# Whole-value secrets: these keys never belong in an evidence pack or map.
_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "private_key",
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookies",
        "set-cookie",
        "auth",
    }
)

# URL/DSN-like values: keep the target, mask embedded credentials.
_CREDENTIAL_URL_KEYS = frozenset({"dsn", "url", "uri", "database_url", "connection_string"})
_URL_USERINFO_PASSWORD = re.compile(
    r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://)(?P<user>[^:/@\s]+):(?P<password>[^@\s]*)@"
)
_URL_QUERY_SECRET = re.compile(
    r"(?i)([?&](?:password|passwd|pwd|secret|token|api_key|apikey|access_key)=)([^&\s]+)"
)
_DSN_KEY_VALUE_SECRET = re.compile(r"(?i)\b(password|passwd|pwd|secret|token)\s*=\s*([^\s;]+)")


def _redact_credential_url(value: str) -> str:
    value = _URL_USERINFO_PASSWORD.sub(
        lambda match: f"{match.group('scheme')}{match.group('user')}:***@", value
    )
    value = _URL_QUERY_SECRET.sub(lambda match: f"{match.group(1)}***", value)
    return _DSN_KEY_VALUE_SECRET.sub(lambda match: f"{match.group(1)}=***", value)


def redact_config(value: Any, *, key: str | None = None) -> Any:
    """Copy a config value with credential-like fields masked.

    Used before persisting run/sink config and before rendering shareable
    artifacts (evidence, map). Sink execution still uses the in-memory config,
    so masking never stops a sweep from connecting.
    """
    lowered = (key or "").lower()
    if value is not None and lowered in _SECRET_KEYS:
        return REDACTED_VALUE
    if isinstance(value, dict):
        return {
            item_key: redact_config(item, key=str(item_key))
            for item_key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_config(item, key=key) for item in value]
    if isinstance(value, str):
        if lowered in _CREDENTIAL_URL_KEYS:
            return _redact_credential_url(value)
        if "://" in value and "@" in value:
            return _redact_credential_url(value)
    return value


def glob_match(value: str, pattern: str) -> bool:
    """Match a reported sink location against a glob pattern.

    Matching is against the whole location string. ``*`` may cross ``/``
    because locations are opaque labels (``invoices/inv-1.json:4``), not
    filesystem paths. There is deliberately no basename fallback: a
    declaration written for ``orders#*`` must not silently cover
    ``backups/orders#*``.
    """
    if not pattern:
        return True
    value = value.replace("\\", "/")
    pattern = pattern.replace("\\", "/")
    if fnmatch.fnmatchcase(value, pattern):
        return True
    if pattern.startswith("**/") and fnmatch.fnmatchcase(value, pattern[3:]):
        return True
    # Treat '*' as also crossing separators for simple scope patterns.
    regex = fnmatch.translate(pattern.replace("/", "\u0000"))
    regex = regex.replace("\u0000", "/")
    try:
        return re.fullmatch(regex, value) is not None
    except re.error:
        return False


def human_bytes(num: int) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} GB"


def truncate(text: str, limit: int = 240) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def relpath_str(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def parse_env_ref(value: str | None) -> str | None:
    """Resolve ``env:NAME`` references used in config files."""
    if value and value.startswith("env:"):
        return os.environ.get(value[4:])
    return value
