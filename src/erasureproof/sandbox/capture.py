"""Local egress capture server.

Stands in for mitmproxy in the lite sandbox: any outbound payload the demo
app sends to the error tracker is recorded as JSONL and swept like any other
sink. Compose mode can point the same sink at the mitmproxy addon output.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ..util import utcnow_iso


class _CaptureServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], out_path: Path):
        super().__init__(address, _CaptureHandler)
        self.out_path = out_path
        self.lock = threading.Lock()
        self.count = 0

    def record(self, record: dict[str, Any]) -> None:
        with self.lock:
            self.out_path.parent.mkdir(parents=True, exist_ok=True)
            with self.out_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
                handle.flush()
            self.count += 1


class _CaptureHandler(BaseHTTPRequestHandler):
    server_version = "ErasureProofCapture/0.1"

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            body = raw.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            body = repr(raw[:2000])
        record = {
            "captured_at": utcnow_iso(),
            "method": self.command,
            "url": self.path,
            "headers": {key.lower(): value for key, value in self.headers.items()},
            "body": body,
        }
        server = self.server
        assert isinstance(server, _CaptureServer)
        server.record(record)
        payload = b'{"ok":true}'
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_GET = _handle

    def log_message(self, *_: Any) -> None:  # silence per-request logging
        return


class CaptureServer:
    def __init__(self, out_path: str | Path, host: str = "127.0.0.1", port: int = 0):
        self.out_path = Path(out_path)
        self.host = host
        self.port = port
        self.server: _CaptureServer | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> CaptureServer:
        self.server = _CaptureServer((self.host, self.port), self.out_path)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(
            target=self.server.serve_forever, name="erasureproof-capture", daemon=True
        )
        self.thread.start()
        return self

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/collect"

    @property
    def count(self) -> int:
        return int(self.server.count) if self.server else 0

    def __enter__(self) -> CaptureServer:
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
