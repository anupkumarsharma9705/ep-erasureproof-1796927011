"""A deliberately buggy food-delivery demo app for ErasureProof.

The bugs are seeded and marked with ``BUG`` comments:

1. Account erasure soft-deletes the user row and leaves the PII behind.
2. Erasure never touches the order search index.
3. Erasure never purges the session cache file.
4. Logs and the third-party error tracker receive raw PII.

It also keeps two lawful-retention surfaces (orders and invoice objects) and
one deliberately unreachable surface (nightly backups) so the policy engine
has something honest to classify.

Synthetic data only. The error tracker is a local capture server.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

APP_VERSION = "demo-1.0"


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class SignupBody(BaseModel):
    name: str
    email: str
    phone: str
    password: str = ""


class OrderBody(BaseModel):
    item: str = "Masala Dosa"
    quantity: int = 1
    address: str
    phone: str | None = None


class TicketBody(BaseModel):
    subject: str = "Support request"
    message: str


class EraseBody(BaseModel):
    confirm: bool = True


class AgeBody(BaseModel):
    days: int = 1200


def mask_email(value: str | None) -> str:
    if not value:
        return "—"
    local, _, domain = value.partition("@")
    return f"{local[:2]}***@{domain}" if domain else "***"


def mask_phone(value: str | None) -> str:
    if not value:
        return "—"
    digits = "".join(ch for ch in value if ch.isdigit())
    return "***" + digits[-2:] if digits else "***"


class Data:
    """Filesystem-backed stores used by the demo app."""

    def __init__(self, root: Path):
        self.root = root
        self.db_path = root / "app.db"
        self.logs = root / "logs"
        self.cache = root / "cache"
        self.search = root / "search"
        self.objects = root / "objects"
        self.backups = root / "backups"
        for directory in (self.logs, self.cache, self.search, self.objects, self.backups):
            directory.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_db(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_active_at TEXT NOT NULL,
                    deleted_at TEXT
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS orders (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    customer_name TEXT NOT NULL,
                    shipping_address TEXT NOT NULL,
                    item TEXT NOT NULL,
                    quantity INTEGER NOT NULL,
                    amount REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS support_tickets (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    # ------------------------------------------------------------- logging
    def append_log(self, line: str) -> None:
        with (self.logs / "app.log").open("a", encoding="utf-8") as handle:
            handle.write(f"{utcnow()} {line}\n")

    def append_security_log(self, line: str) -> None:
        with (self.logs / "security.log").open("a", encoding="utf-8") as handle:
            handle.write(f"{utcnow()} {line}\n")

    # --------------------------------------------------------------- cache
    def cache_path(self, token: str) -> Path:
        return self.cache / f"session-{token}.json"

    def write_cache(self, token: str, user: sqlite3.Row) -> None:
        self.cache_path(token).write_text(
            json.dumps(
                {
                    "user_id": user["id"],
                    "name": user["name"],
                    "email": user["email"],
                    "phone": user["phone"],
                    "session": token,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    # -------------------------------------------------------------- search
    def index_document(self, document: dict[str, Any]) -> None:
        with (self.search / "orders.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(document) + "\n")

    # ------------------------------------------------------------- backups
    def write_backup(self, user_id: str) -> None:
        with self.connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            orders = conn.execute("SELECT * FROM orders WHERE user_id = ?", (user_id,)).fetchall()
        payload = {
            "kind": "nightly-backup",
            "created_at": utcnow(),
            "user": dict(user) if user else None,
            "orders": [dict(order) for order in orders],
        }
        path = self.backups / "nightly" / (
            f"backup-{int(time.time())}-{secrets.token_hex(2)}-{user_id}.json"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def create_app(data_dir: Path | str, tracker_url: str | None = None) -> FastAPI:
    data = Data(Path(data_dir))
    tracker = tracker_url or os.environ.get("EP_TRACKER_URL")

    app = FastAPI(title="Canary Kitchen", version=APP_VERSION)

    @app.middleware("http")
    async def security_log(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        client = request.client.host if request.client else "-"
        data.append_security_log(
            f'method={request.method} path={request.url.path} client={client} status={response.status_code}'
        )
        return response

    def session_user(request: Request) -> sqlite3.Row | None:
        token = request.cookies.get("ep_session")
        if not token:
            return None
        with data.connect() as conn:
            row = conn.execute(
                """SELECT u.*, s.token AS session_token FROM sessions s
                   JOIN users u ON u.id = s.user_id
                   WHERE s.token = ? AND u.deleted_at IS NULL""",
                (token,),
            ).fetchone()
        return row

    def require_user(request: Request) -> sqlite3.Row:
        user = session_user(request)
        if user is None:
            raise HTTPException(status_code=401, detail="not signed in")
        return user

    def touch(user_id: str) -> None:
        with data.connect() as conn:
            conn.execute("UPDATE users SET last_active_at = ? WHERE id = ?", (utcnow(), user_id))

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"ok": True, "app": "canary-kitchen", "version": APP_VERSION}

    @app.post("/api/signup", status_code=201)
    def signup(body: SignupBody, response: Response) -> dict[str, Any]:
        user_id = "usr_" + secrets.token_hex(6)
        token = "sess_" + secrets.token_hex(12)
        now = utcnow()
        with data.connect() as conn:
            conn.execute(
                """INSERT INTO users (id, name, email, phone, created_at, last_active_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (user_id, body.name, body.email, body.phone, now, now),
            )
            conn.execute(
                "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
                (token, user_id, now),
            )
        response.set_cookie("ep_session", token, httponly=True, samesite="lax")
        user = {
            "id": user_id,
            "name": body.name,
            "email": body.email,
            "phone": body.phone,
        }
        data.write_cache(token, user)  # type: ignore[arg-type]
        data.index_document(
            {
                "doc_id": f"customer-{user_id}",
                "user_id": user_id,
                "type": "customer",
                "name": body.name,
                "email": body.email,
                "phone": body.phone,
            }
        )
        data.write_backup(user_id)
        # BUG 4a: raw identity values written to the application log.
        data.append_log(f"signup user_id={user_id} email={body.email} phone={body.phone}")
        return {"user_id": user_id, "message": "welcome"}

    @app.get("/api/me")
    def me(request: Request) -> dict[str, Any]:
        user = require_user(request)
        return {"user_id": user["id"], "name": user["name"], "email": user["email"]}

    @app.post("/api/orders", status_code=201)
    def create_order(body: OrderBody, request: Request) -> dict[str, Any]:
        user = require_user(request)
        order_id = "ord_" + secrets.token_hex(5)
        amount = round(149.0 + (len(body.item) * 7) % 300, 2)
        now = utcnow()
        with data.connect() as conn:
            conn.execute(
                """INSERT INTO orders
                   (id, user_id, customer_name, shipping_address, item, quantity, amount, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    order_id,
                    user["id"],
                    user["name"],
                    body.address,
                    body.item,
                    body.quantity,
                    amount,
                    now,
                ),
            )
        data.index_document(
            {
                "doc_id": f"order-{order_id}",
                "user_id": user["id"],
                "type": "order",
                "item": body.item,
                "customer_name": user["name"],
                "email": user["email"],
                "address": body.address,
            }
        )
        invoice = {
            "invoice_id": f"inv-{order_id}",
            "order_id": order_id,
            "customer_name": user["name"],
            "billing_address": body.address,
            "item": body.item,
            "quantity": body.quantity,
            "amount": amount,
            "issued_at": now,
            "note": "retained for invoice and tax records under the demo retention manifest",
        }
        invoice_path = data.objects / "invoices" / f"inv-{order_id}.json"
        invoice_path.parent.mkdir(parents=True, exist_ok=True)
        invoice_path.write_text(json.dumps(invoice, indent=2), encoding="utf-8")
        # BUG 4b: raw phone number appended to the application log.
        data.append_log(f"order_created order_id={order_id} phone={body.phone or user['phone']}")
        touch(user["id"])
        return {"order_id": order_id, "amount": amount}

    @app.post("/api/support/tickets", status_code=201)
    def support_ticket(body: TicketBody, request: Request) -> dict[str, Any]:
        user = require_user(request)
        ticket_id = "tkt_" + secrets.token_hex(5)
        with data.connect() as conn:
            conn.execute(
                """INSERT INTO support_tickets (id, user_id, subject, message, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (ticket_id, user["id"], body.subject, body.message, utcnow()),
            )
        return {"ticket_id": ticket_id, "message": "our team will reach out"}

    @app.post("/api/account/erase")
    def erase_account(request: Request, body: EraseBody | None = None) -> JSONResponse:
        user = require_user(request)
        user_id = user["id"]
        data.write_backup(user_id)  # pre-erase snapshot; backups are an unknown scope

        with data.connect() as conn:
            conn.execute("DELETE FROM support_tickets WHERE user_id = ?", (user_id,))
            # BUG 1: soft delete keeps name, email and phone in the users row.
            conn.execute("UPDATE users SET deleted_at = ? WHERE id = ?", (utcnow(), user_id))
        # BUG 2: the search index is never updated.
        # BUG 3: the session cache file is never purged.
        # BUG 4c: raw identity values appended to the erasure log.
        data.append_log(f"account_erased user_id={user_id} email={user['email']} phone={user['phone']}")
        return JSONResponse(
            {
                "deleted": True,
                "message": "Account deleted. All personal data has been removed.",
            }
        )

    def send_error_report(user: sqlite3.Row | None, message: str) -> None:
        if not tracker:
            return
        payload = {
            "event": "server_error",
            "release": APP_VERSION,
            "route": "/api/debug/boom",
            "timestamp": utcnow(),
            "message": message,
            # BUG 4d: raw PII leaves the building in the error-tracker payload.
            "user": (
                {
                    "id": user["id"],
                    "email": user["email"],
                    "phone": user["phone"],
                }
                if user
                else None
            ),
        }
        try:
            httpx.post(tracker, json=payload, timeout=2.0)
        except httpx.HTTPError:
            pass

    @app.get("/api/debug/boom")
    def boom(request: Request) -> JSONResponse:
        user = session_user(request)
        send_error_report(user, "KeyError: 'delivery_window' in order projection")
        if user:
            data.append_log(f"error user_id={user['id']} email={user['email']} stack=boom")
        return JSONResponse(
            status_code=500,
            content={"error": "internal server error", "incident": "INC-" + secrets.token_hex(3)},
        )

    @app.post("/api/admin/age-account")
    def age_account(body: AgeBody, request: Request) -> dict[str, Any]:
        user = require_user(request)
        aged = (datetime.now(UTC) - timedelta(days=body.days)).isoformat(timespec="seconds")
        with data.connect() as conn:
            conn.execute("UPDATE users SET last_active_at = ? WHERE id = ?", (aged, user["id"]))
        return {"user_id": user["id"], "last_active_at": aged}

    @app.post("/api/admin/run-retention")
    def run_retention(request: Request) -> dict[str, Any]:
        cutoff = datetime.now(UTC) - timedelta(days=1095)
        removed = 0
        with data.connect() as conn:
            rows = conn.execute(
                "SELECT id FROM users WHERE last_active_at < ?", (cutoff.isoformat(),)
            ).fetchall()
            for row in rows:
                conn.execute("DELETE FROM users WHERE id = ?", (row["id"],))
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
                conn.execute("DELETE FROM orders WHERE user_id = ?", (row["id"],))
                conn.execute("DELETE FROM support_tickets WHERE user_id = ?", (row["id"],))
                removed += 1
        data.append_log(f"retention_job removed={removed}")
        return {"removed": removed}

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Canary Kitchen demo app")
    parser.add_argument("--host", default=os.environ.get("EP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("EP_PORT", "8090")))
    parser.add_argument("--data-dir", default=os.environ.get("EP_DATA_DIR", "./data"))
    parser.add_argument("--tracker-url", default=os.environ.get("EP_TRACKER_URL", ""))
    args = parser.parse_args()
    app = create_app(Path(args.data_dir), args.tracker_url or None)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
