"""Sweeper plugin interface shared by every sink implementation."""

from __future__ import annotations

import fnmatch
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..canary import CanaryIndex
from ..util import redact_context, relpath_str

DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
DEFAULT_IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "ep-out",
}


@dataclass
class RawHit:
    sink_key: str
    location: str
    canary_id: str
    matched_encoding: str
    redacted_context: str
    occurrences: int = 1


@dataclass
class SweepOutput:
    hits: list[RawHit] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


PREFERRED_ENCODINGS = ("plain", "lower", "upper", "digits_only", "url", "json")


def best_match_per_canary(matches: list[Any]) -> dict[str, Any]:
    """Collapse matches to one per canary, preferring readable encodings."""
    selected: dict[str, Any] = {}
    for match in matches:
        current = selected.get(match.canary_id)
        if current is None:
            selected[match.canary_id] = match
            continue
        current_rank = PREFERRED_ENCODINGS.index(current.encoding) if current.encoding in PREFERRED_ENCODINGS else 99
        new_rank = PREFERRED_ENCODINGS.index(match.encoding) if match.encoding in PREFERRED_ENCODINGS else 99
        if new_rank < current_rank:
            selected[match.canary_id] = match
    return selected


def decode_bytes(data: bytes) -> tuple[str, bool]:
    """Decode bytes lossily; report whether the content looked binary."""
    binary = b"\x00" in data[:8192]
    return data.decode("utf-8", errors="replace"), binary


class BaseSweeper(ABC):
    kind: str = "base"

    def __init__(self, sink_key: str, options: dict[str, Any], index: CanaryIndex):
        self.sink_key = sink_key
        self.options = options
        self.index = index

    @abstractmethod
    def sweep(self) -> SweepOutput:
        """Return every canary found in this sink."""

    # ------------------------------------------------------------ helpers
    def _hits_in_text(
        self,
        text: str,
        *,
        location_prefix: str,
        line_numbers: bool = True,
        canary_index: CanaryIndex | None = None,
    ) -> list[RawHit]:
        index = canary_index or self.index
        matches = index.search(text)
        if not matches:
            return []
        selected = best_match_per_canary(matches)
        hits: list[RawHit] = []
        for canary_id, match in selected.items():
            if line_numbers:
                line = text.count("\n", 0, match.index) + 1
                location = f"{location_prefix}:{line}"
            else:
                location = location_prefix
            context = redact_context(text, index.all_encodings, anchor=match.index)
            hits.append(
                RawHit(
                    sink_key=self.sink_key,
                    location=location,
                    canary_id=canary_id,
                    matched_encoding=match.encoding,
                    redacted_context=context,
                )
            )
        return hits

    def _scan_file(
        self,
        path: Path,
        *,
        root: Path | None = None,
        max_bytes: int = DEFAULT_MAX_FILE_BYTES,
        line_numbers: bool = True,
    ) -> tuple[list[RawHit], str | None]:
        try:
            size = path.stat().st_size
            if size == 0:
                return [], None
            with path.open("rb") as handle:
                data = handle.read(max_bytes)
        except OSError as exc:
            return [], f"cannot read {path}: {exc}"
        text, binary = decode_bytes(data)
        location = relpath_str(path, root) if root else path.as_posix()
        hits = self._hits_in_text(text, location_prefix=location, line_numbers=line_numbers and not binary)
        warning = None
        if size > max_bytes:
            warning = f"{location} larger than {max_bytes} bytes; scanned prefix only"
        return hits, warning

    @staticmethod
    def _iter_files(
        roots: Iterable[Path],
        *,
        include: list[str] | None = None,
        exclude: list[str] | None = None,
        ignored_dirs: set[str] | None = None,
        follow_symlinks: bool = False,
        warnings: list[str] | None = None,
    ) -> Iterator[Path]:
        ignored = ignored_dirs or DEFAULT_IGNORED_DIRS
        reported_ignored: set[str] = set()
        for root in roots:
            if root.is_file():
                yield root
                continue
            if not root.exists():
                continue
            for path in root.rglob("*"):
                relative = path.relative_to(root)
                ignored_index = next(
                    (
                        index
                        for index, part in enumerate(relative.parts)
                        if part in ignored
                    ),
                    None,
                )
                if ignored_index is not None:
                    ignored_dir = root.joinpath(*relative.parts[: ignored_index + 1])
                    marker = ignored_dir.as_posix()
                    if warnings is not None and marker not in reported_ignored:
                        reported_ignored.add(marker)
                        warnings.append(
                            f"{ignored_dir.relative_to(root).as_posix()}: ignored directory "
                            f"'{relative.parts[ignored_index]}' not scanned; contents not verified"
                        )
                    continue
                if path.is_symlink() and not follow_symlinks:
                    if warnings is not None:
                        warnings.append(
                            f"{relative.as_posix()}: symlink not followed; "
                            "target contents not verified"
                        )
                    continue
                if path.is_dir():
                    continue
                posix = path.as_posix()
                if include and not any(fnmatch.fnmatch(posix, pattern) for pattern in include):
                    continue
                if exclude and any(fnmatch.fnmatch(posix, pattern) for pattern in exclude):
                    continue
                yield path
