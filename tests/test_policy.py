"""Deterministic policy classification."""

from __future__ import annotations

from erasureproof.config import RetentionDeclaration, RetentionManifest
from erasureproof.models import FieldType, VerdictClass
from erasureproof.policy.engine import judge, load_policy_pack


def hit(
    *,
    sink_key: str = "app-db",
    kind: str = "sqlite",
    location: str = "orders#1.customer_name",
    field_type: str = "name",
) -> dict[str, str]:
    return {
        "id": f"hit_{sink_key}_{field_type}",
        "sink_key": sink_key,
        "kind": kind,
        "location": location,
        "field_type": field_type,
    }


def classify(hits, manifest: RetentionManifest | None = None):
    pack, _ = load_policy_pack()
    return judge(
        run_id="run_test",
        hits=hits,
        pack=pack,
        manifest=manifest or RetentionManifest(),
    )


def test_unmatched_residual_is_a_violation() -> None:
    verdicts = classify([hit()])
    assert verdicts[0].cls is VerdictClass.VIOLATION
    assert verdicts[0].rule_id == "DPDP-R8-ERASE"


def test_declared_retention_matches_by_sink_scope_and_field() -> None:
    manifest = RetentionManifest(
        declarations=[
            RetentionDeclaration(
                id="orders-retention",
                sink="app-db",
                location="orders#*",
                fields=[FieldType.NAME, FieldType.ADDRESS],
                basis="tax records",
                citation="Owner declaration",
                max_days=2920,
            )
        ]
    )
    matches = classify(
        [
            hit(location="orders#1.customer_name", field_type="name"),
            hit(location="orders#1.shipping_address", field_type="address"),
            hit(location="users#1.email", field_type="email"),
        ],
        manifest,
    )
    by_location = {verdict.hit_id: verdict for verdict in matches}
    assert by_location["hit_app-db_name"].cls is VerdictClass.DECLARED_RETENTION
    assert by_location["hit_app-db_address"].cls is VerdictClass.DECLARED_RETENTION
    assert by_location["hit_app-db_email"].cls is VerdictClass.VIOLATION


def test_field_filter_is_enforced() -> None:
    manifest = RetentionManifest(
        declarations=[
            RetentionDeclaration(
                id="name-only",
                sink="app-db",
                location="*",
                fields=[FieldType.NAME],
                basis="name retention",
            )
        ]
    )
    verdicts = classify(
        [
            hit(location="users#1.name", field_type="name"),
            hit(location="users#1.email", field_type="email"),
        ],
        manifest,
    )
    classes = {verdict.hit_id: verdict.cls for verdict in verdicts}
    assert classes["hit_app-db_name"] is VerdictClass.DECLARED_RETENTION
    assert classes["hit_app-db_email"] is VerdictClass.VIOLATION


def test_unknown_scope_wins_over_violation() -> None:
    verdicts = classify(
        [
            hit(
                sink_key="backups",
                kind="files",
                location="nightly/backup-1.json:6",
                field_type="name",
            )
        ]
    )
    assert verdicts[0].cls is VerdictClass.UNKNOWN
    assert verdicts[0].rule_id == "EP-BACKUPS"


def test_manifest_beats_policy_pack() -> None:
    manifest = RetentionManifest(
        declarations=[
            RetentionDeclaration(
                id="owner-declared",
                sink="backups",
                location="*",
                basis="owner says backups are retained",
            )
        ]
    )
    verdicts = classify(
        [hit(sink_key="backups", kind="files", location="nightly/backup-1.json:6")],
        manifest,
    )
    assert verdicts[0].cls is VerdictClass.DECLARED_RETENTION
    assert verdicts[0].rule_id == "owner-declared"
