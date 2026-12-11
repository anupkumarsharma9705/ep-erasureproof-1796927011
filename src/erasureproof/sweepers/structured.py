"""Structured heterogeneous sink sweepers.

Each sweeper turns a sink config into canary hits. All of them are
read-only and deterministic: no AI, no guessing, no production data.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import httpx

from ..util import parse_env_ref, sha256_text, truncate
from .base import BaseSweeper, RawHit, SweepOutput, best_match_per_canary


def _single_pk_column(conn: Any, schema: str, table: str) -> str | None:
    """Return the primary-key column when the table has exactly one, else None."""
    try:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT a.attname
                   FROM pg_index i
                   JOIN pg_attribute a
                     ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                   JOIN pg_class c ON c.oid = i.indrelid
                   JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE i.indisprimary AND n.nspname = %s AND c.relname = %s
                   ORDER BY a.attnum""",
                (schema, table),
            )
            columns = [row["attname"] for row in cur.fetchall()]
    except Exception:  # noqa: BLE001 - fall back to content-addressed locations
        return None
    return columns[0] if len(columns) == 1 else None


def _value_to_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")[:1_000_000]
    if isinstance(value, (str, int, float, bool)):
        return str(value)[:1_000_000]
    return json.dumps(value, ensure_ascii=False, default=str)[:1_000_000]


class SqliteSweeper(BaseSweeper):
    kind = "sqlite"

    def sweep(self) -> SweepOutput:
        output = SweepOutput()
        raw_path = self.options.get("path")
        if not raw_path:
            output.warnings.append("no sqlite path configured")
            return output
        path = Path(parse_env_ref(str(raw_path)) or str(raw_path))
        if not path.exists():
            output.warnings.append(f"sqlite database does not exist: {path}")
            return output
        max_rows = int(self.options.get("max_rows", 200_000))
        max_hits = int(self.options.get("max_hits", 500))
        conn = sqlite3.connect(path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only = ON")
            tables = [
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                )
            ]
            for table in tables:
                if len(output.hits) >= max_hits:
                    break
                rows_scanned = 0
                truncated_rows = False
                quoted = '"' + table.replace('"', '""') + '"'
                # Fetch one extra row so a table that merely has exactly
                # max_rows rows is not reported as truncated.
                try:
                    cursor = conn.execute(
                        f"SELECT rowid AS _ep_rowid, * FROM {quoted} LIMIT {max_rows + 1}"
                    )
                except sqlite3.OperationalError:
                    cursor = conn.execute(f"SELECT * FROM {quoted} LIMIT {max_rows + 1}")
                for row in cursor:
                    if rows_scanned >= max_rows:
                        truncated_rows = True
                        break
                    rows_scanned += 1
                    if "_ep_rowid" in row.keys():
                        row_key: str | int = row["_ep_rowid"]
                    else:
                        # WITHOUT ROWID tables have no stable rowid. Address
                        # the row by its content so adding an unrelated row
                        # cannot shift this location.
                        row_key = sha256_text(
                            json.dumps(dict(row), sort_keys=True, default=str)
                        )[:16]
                    for column in row.keys():
                        if column == "_ep_rowid":
                            continue
                        text = _value_to_text(row[column])
                        if not text:
                            continue
                        matches = self.index.search(text)
                        if not matches:
                            continue
                        for canary_id, match in best_match_per_canary(matches).items():
                            output.hits.append(
                                RawHit(
                                    sink_key=self.sink_key,
                                    location=f"{table}#{row_key}.{column}",
                                    canary_id=canary_id,
                                    matched_encoding=match.encoding,
                                    redacted_context=truncate(match.context),
                                )
                            )
                            if len(output.hits) >= max_hits:
                                output.warnings.append(
                                    f"{path.name}: hit limit {max_hits} reached; sweep truncated"
                                )
                                break
                        if len(output.hits) >= max_hits:
                            break
                    if len(output.hits) >= max_hits:
                        break
                if truncated_rows:
                    output.warnings.append(
                        f"{table}: row limit {max_rows} reached; unscanned rows not verified"
                    )
        finally:
            conn.close()
        return output


class PostgresSweeper(BaseSweeper):
    kind = "postgres"

    def sweep(self) -> SweepOutput:
        output = SweepOutput()
        try:
            import psycopg  # type: ignore[import-not-found]
            from psycopg.rows import dict_row  # type: ignore[import-not-found]
        except ImportError:
            output.warnings.append(
                "psycopg is not installed; install with `pip install erasureproof[postgres]`"
            )
            return output
        dsn = parse_env_ref(str(self.options.get("dsn") or self.options.get("url") or ""))
        if not dsn:
            output.warnings.append("no postgres dsn configured")
            return output
        max_rows = int(self.options.get("max_rows", 100_000))
        max_hits = int(self.options.get("max_hits", 500))
        try:
            conn = psycopg.connect(dsn, connect_timeout=10, row_factory=dict_row)
        except Exception as exc:  # noqa: BLE001 - drivers raise many exception types
            output.warnings.append(f"cannot connect to postgres: {exc}")
            return output
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT table_schema, table_name FROM information_schema.tables
                       WHERE table_type = 'BASE TABLE'
                         AND table_schema NOT IN ('pg_catalog', 'information_schema')
                       ORDER BY table_schema, table_name"""
                )
                tables = cur.fetchall()
            for table in tables:
                if len(output.hits) >= max_hits:
                    break
                schema = table["table_schema"]
                name = table["table_name"]
                identifier = (
                    '"' + schema.replace('"', '""') + '"."' + name.replace('"', '""') + '"'
                )
                # Locations must be stable across runs, or retention
                # declarations silently stop matching when the planner
                # reorders rows. Prefer the primary key; otherwise address the
                # row by a content hash (stable while the row is unchanged).
                pk_column = _single_pk_column(conn, schema, name)
                try:
                    with conn.cursor() as cur:
                        if pk_column:
                            quoted_pk = '"' + pk_column.replace('"', '""') + '"'
                            cur.execute(
                                f"SELECT * FROM {identifier} "
                                f"ORDER BY {quoted_pk} LIMIT {max_rows + 1}"
                            )
                        else:
                            cur.execute(f"SELECT * FROM {identifier} LIMIT {max_rows + 1}")
                        rows = cur.fetchall()
                except Exception as exc:  # noqa: BLE001
                    output.warnings.append(f"cannot scan {schema}.{name}: {exc}")
                    conn.rollback()
                    continue
                truncated_rows = len(rows) > max_rows
                for row in rows[:max_rows]:
                    if pk_column:
                        row_key = str(row.get(pk_column))
                    else:
                        row_key = sha256_text(
                            json.dumps(row, sort_keys=True, default=str)
                        )[:16]
                    for column, value in row.items():
                        text = _value_to_text(value)
                        if not text:
                            continue
                        matches = self.index.search(text)
                        if not matches:
                            continue
                        for canary_id, match in best_match_per_canary(matches).items():
                            output.hits.append(
                                RawHit(
                                    sink_key=self.sink_key,
                                    location=f"{schema}.{name}#{row_key}.{column}",
                                    canary_id=canary_id,
                                    matched_encoding=match.encoding,
                                    redacted_context=truncate(match.context),
                                )
                            )
                            if len(output.hits) >= max_hits:
                                break
                        if len(output.hits) >= max_hits:
                            break
                    if len(output.hits) >= max_hits:
                        break
                if truncated_rows:
                    output.warnings.append(
                        f"{schema}.{name}: row limit {max_rows} reached; "
                        "unscanned rows not verified"
                    )
                if len(output.hits) >= max_hits:
                    output.warnings.append(
                        f"{schema}.{name}: hit limit {max_hits} reached; sweep truncated"
                    )
        finally:
            conn.close()
        return output


class RedisSweeper(BaseSweeper):
    kind = "redis"

    def sweep(self) -> SweepOutput:
        output = SweepOutput()
        try:
            import redis  # type: ignore[import-not-found]
        except ImportError:
            output.warnings.append(
                "redis is not installed; install with `pip install erasureproof[redis]`"
            )
            return output
        url = parse_env_ref(str(self.options.get("url") or self.options.get("dsn") or ""))
        if not url:
            output.warnings.append("no redis url configured")
            return output
        max_keys = int(self.options.get("max_keys", 50_000))
        max_hits = int(self.options.get("max_hits", 500))
        try:
            client = redis.Redis.from_url(url, decode_responses=False, socket_timeout=10)
            client.ping()
        except Exception as exc:  # noqa: BLE001
            output.warnings.append(f"cannot connect to redis: {exc}")
            return output
        scanned = 0
        try:
            for key in client.scan_iter(count=1000):
                scanned += 1
                if scanned > max_keys or len(output.hits) >= max_hits:
                    output.warnings.append(f"redis key limit reached ({max_keys})")
                    break
                key_text = _value_to_text(key) or ""
                values: list[tuple[str, Any]] = [(f"redis:{key_text}", key_text)]
                try:
                    key_type = client.type(key)
                    if isinstance(key_type, bytes):
                        key_type = key_type.decode()
                    if key_type == "string":
                        values.append((f"redis:{key_text}", client.get(key)))
                    elif key_type == "hash":
                        for field, value in client.hgetall(key).items():
                            values.append((f"redis:{key_text}.{_value_to_text(field)}", value))
                    elif key_type == "list":
                        for index, value in enumerate(client.lrange(key, 0, -1)):
                            values.append((f"redis:{key_text}[{index}]", value))
                    elif key_type == "set":
                        for value in client.smembers(key):
                            values.append((f"redis:{key_text}{{{_value_to_text(value)}}}", value))
                    elif key_type == "zset":
                        for value, _score in client.zrange(key, 0, -1, withscores=True):
                            values.append((f"redis:{key_text}.{_value_to_text(value)}", value))
                    elif key_type == "stream":
                        for entry_id, fields in client.xrange(key):
                            for field, value in fields.items():
                                values.append(
                                    (f"redis:{key_text}[{_value_to_text(entry_id)}].{_value_to_text(field)}", value)
                                )
                except Exception as exc:  # noqa: BLE001
                    output.warnings.append(f"cannot read redis key {key_text}: {exc}")
                    continue
                for location, value in values:
                    text = _value_to_text(value) or ""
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
                                redacted_context=truncate(match.context),
                            )
                        )
                        if len(output.hits) >= max_hits:
                            break
                    if len(output.hits) >= max_hits:
                        break
        finally:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        return output


class OpenSearchSweeper(BaseSweeper):
    kind = "opensearch"

    def sweep(self) -> SweepOutput:
        output = SweepOutput()
        url = parse_env_ref(str(self.options.get("url") or self.options.get("dsn") or ""))
        if not url:
            output.warnings.append("no opensearch url configured")
            return output
        index = str(self.options.get("index", "_all"))
        username = parse_env_ref(str(self.options.get("username", ""))) or None
        password = parse_env_ref(str(self.options.get("password", ""))) or None
        auth = (username, password) if username and password else None
        verify = bool(self.options.get("verify_ssl", True))
        max_docs = int(self.options.get("max_docs", 50_000))
        max_hits = int(self.options.get("max_hits", 500))
        try:
            with httpx.Client(
                base_url=url.rstrip("/"),
                auth=auth,
                verify=verify,
                timeout=20.0,
                headers={"Content-Type": "application/json"},
            ) as client:
                response = client.post(
                    f"/{index}/_search",
                    params={"scroll": "1m", "size": min(500, max_docs)},
                    json={"query": {"match_all": {}}},
                )
                response.raise_for_status()
                payload = response.json()
                scroll_id = payload.get("_scroll_id")
                scanned = 0
                truncated_docs = False
                truncated_hits = False
                try:
                    while True:
                        page = payload.get("hits", {}).get("hits", [])
                        if not page:
                            break
                        stop = False
                        for offset, doc in enumerate(page):
                            if scanned >= max_docs:
                                # A document exists beyond the scan budget, so
                                # the unscanned region must become unknown.
                                truncated_docs = True
                                stop = True
                                break
                            scanned += 1
                            doc_index = doc.get("_index", index)
                            doc_id = doc.get("_id", "?")
                            source = json.dumps(doc.get("_source", doc), ensure_ascii=False)
                            matches = self.index.search(source)
                            if not matches:
                                continue
                            for canary_id, match in best_match_per_canary(matches).items():
                                if len(output.hits) >= max_hits:
                                    # This document still contains a canary the
                                    # report cannot include: the hit cap hid it.
                                    truncated_hits = True
                                    break
                                output.hits.append(
                                    RawHit(
                                        sink_key=self.sink_key,
                                        location=f"{doc_index}#{doc_id}",
                                        canary_id=canary_id,
                                        matched_encoding=match.encoding,
                                        redacted_context=truncate(match.context),
                                    )
                                )
                            if truncated_hits:
                                stop = True
                                break
                            if len(output.hits) >= max_hits:
                                # The cap is full. Stop collecting, but only
                                # warn if a document actually remains unscanned;
                                # an exact-end cap is complete coverage.
                                remaining = len(page) - offset - 1
                                if remaining > 0:
                                    truncated_hits = True
                                elif scroll_id:
                                    probe = client.post(
                                        "/_search/scroll",
                                        json={"scroll": "1m", "scroll_id": scroll_id},
                                    )
                                    probe.raise_for_status()
                                    probe_payload = probe.json()
                                    scroll_id = probe_payload.get("_scroll_id", scroll_id)
                                    truncated_hits = bool(
                                        probe_payload.get("hits", {}).get("hits")
                                    )
                                stop = True
                                break
                        if stop:
                            break
                        if not scroll_id:
                            break
                        response = client.post(
                            "/_search/scroll",
                            json={"scroll": "1m", "scroll_id": scroll_id},
                        )
                        response.raise_for_status()
                        payload = response.json()
                        scroll_id = payload.get("_scroll_id", scroll_id)
                finally:
                    if scroll_id:
                        try:
                            client.delete("/_search/scroll", json={"scroll_id": scroll_id})
                        except Exception:  # noqa: BLE001
                            pass
                if truncated_docs:
                    output.warnings.append(
                        f"opensearch document limit {max_docs} reached; "
                        "unscanned documents not verified"
                    )
                if truncated_hits:
                    output.warnings.append(
                        f"opensearch hit limit {max_hits} reached; "
                        "additional residual hits may be unreported"
                    )
        except Exception as exc:  # noqa: BLE001
            output.warnings.append(f"opensearch sweep failed: {exc}")
        return output


class DockerLogsSweeper(BaseSweeper):
    kind = "docker_logs"

    def sweep(self) -> SweepOutput:
        output = SweepOutput()
        containers: Iterable[str] = self.options.get("containers", [])
        if isinstance(containers, str):
            containers = [containers]
        if not containers:
            output.warnings.append("no containers configured")
            return output
        for container in containers:
            try:
                process = subprocess.run(
                    ["docker", "logs", "--timestamps", str(container)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=60,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                output.warnings.append(f"cannot read docker logs for {container}: {exc}")
                continue
            if process.returncode != 0:
                output.warnings.append(
                    f"docker logs {container} failed: {truncate(process.stderr or '', 200)}"
                )
                continue
            output.hits.extend(
                self._hits_in_text(
                    process.stdout,
                    location_prefix=f"docker:{container}",
                    line_numbers=True,
                )
            )
        return output
