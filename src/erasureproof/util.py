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


def redact_context(text: str, needles: Iterable[str], *, window: int = 36) -> str:
    """Return a short, canary-bearing context snippet with the canary redacted."""
    for needle in sorted(needles, key=len, reverse=True):
        idx = text.find(needle)
        if idx >= 0:
            start = max(0, idx - window)
            end = min(len(text), idx + len(needle) + window)
            snippet = text[start:end].replace("\n", " ").replace("\r", " ")
            snippet = re.sub(r"\s+", " ", snippet).strip()
            return snippet.replace(needle, redact(needle))
    snippet = re.sub(r"\s+", " ", text[: window * 2]).strip()
    return snippet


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
