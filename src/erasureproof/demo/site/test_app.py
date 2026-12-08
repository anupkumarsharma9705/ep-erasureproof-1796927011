"""Smoke tests for the demo app.

These tests deliberately do not assert that erasure reaches every sink:
that gap is exactly the seeded bug ErasureProof is built to find. They do
assert that ordinary flows work and that the lawful invoice record survives,
so a proposed fix cannot regress the product.
"""

from __future__ import annotations

import json
from pathlib import Path

from app import create_app
from fastapi.testclient import TestClient


def make_client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(tmp_path, tracker_url=None))


def test_health(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["ok"] is True


def test_signup_order_erase_flow(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    signup = client.post(
        "/api/signup",
        json={
            "name": "Canariana Testperson",
            "email": "canary.test@canary.invalid",
            "phone": "9999900000",
            "password": "CanaryPass123!",
        },
    )
    assert signup.status_code == 201
    user_id = signup.json()["user_id"]

    order = client.post(
        "/api/orders",
        json={
            "item": "Masala Dosa",
            "quantity": 2,
            "address": "1 Canary Lane, Testville",
            "phone": "9999900000",
        },
    )
    assert order.status_code == 201
    order_id = order.json()["order_id"]

    invoice = tmp_path / "objects" / "invoices" / f"inv-{order_id}.json"
    assert invoice.exists()
    invoice_payload = json.loads(invoice.read_text(encoding="utf-8"))
    assert invoice_payload["customer_name"] == "Canariana Testperson"
    assert invoice_payload["billing_address"] == "1 Canary Lane, Testville"

    assert client.get("/api/me").status_code == 200
    erased = client.post("/api/account/erase", json={"confirm": True})
    assert erased.status_code == 200
    assert erased.json()["deleted"] is True
    assert client.get("/api/me").status_code == 401
    assert order_id
    assert user_id
