"""Filesystem sweepers: files, logs, and captured outbound payloads."""

from __future__ import annotations

import json
from pathlib import Path

from ..util import parse_env_ref
from .base import (
    DEFAULT_MAX_FILE_BYTES,
    BaseSweeper,
    RawHit,
    SweepOutput,
    best_match_per_canary,
)


class FilesSweeper(BaseSweeper):
    """Scan files under one or more roots. Used for file caches, search
    indexes, object stores, backups and plain log directories."""

    kind = "files"

    def sweep(self) -> SweepOutput:
        output = SweepOutput()
        roots: list[Path] = []
        if "paths" in self.options:
            roots.extend(Path(parse_env_ref(str(p)) or str(p)) for p in self.options["paths"])
        if "root" in self.options:
            roots.append(Path(parse_env_ref(str(self.options["root"])) or str(self.options["root"])))
        if "path" in self.options:
            roots.append(Path(parse_env_ref(str(self.options["path"])) or str(self.options["path"])))
        if not roots:
            output.warnings.append("no root/paths configured")
            return output
        max_bytes = int(self.options.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES))
        for root in roots:
            if not root.exists():
                output.warnings.append(f"path does not exist: {root}")
                continue
            for file_path in self._iter_files(
                [root],
                include=self.options.get("include"),
                exclude=self.options.get("exclude"),
                follow_symlinks=bool(self.options.get("follow_symlinks", False)),
                warnings=output.warnings,
            ):
                hits, warning = self._scan_file(
                    file_path,
                    root=root if root.is_dir() else root.parent,
                    max_bytes=max_bytes,
                    line_numbers=True,
                )
                output.hits.extend(hits)
                if warning:
                    output.warnings.append(warning)
        return output


class LogsSweeper(FilesSweeper):
    """Line-oriented scan of application and container log files."""

    kind = "logs"


class EgressSweeper(BaseSweeper):
    """Scan captured outbound HTTP requests (mitmproxy JSONL or the local
    capture server) so third-party payloads are part of the sweep."""

    kind = "egress"

    def sweep(self) -> SweepOutput:
        output = SweepOutput()
        capture = self.options.get("capture") or self.options.get("path")
        if not capture:
            output.warnings.append("no capture path configured")
            return output
        path = Path(parse_env_ref(str(capture)) or str(capture))
        if not path.exists():
            output.warnings.append(f"capture file does not exist: {path}")
            return output
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            output.warnings.append(f"cannot read capture file: {exc}")
            return output
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                record = {"raw": line}
            method = str(record.get("method", "?"))
            url = str(record.get("url", "capture"))
            location = f"egress#{number} {method} {url}"
            # Search the full record, including headers and body.
            text = json.dumps(record, ensure_ascii=False)
            matches = self.index.search(text)
            if not matches:
                continue
            for canary_id, match in best_match_per_canary(matches).items():
                output.hits.append(
                    RawHit(
                        sink_key=self.sink_key,
                        location=location,
                        canary_id=canary_id,
                        matched_encoding=match.encoding,
                        redacted_context=match.context,
                    )
                )
        return output
