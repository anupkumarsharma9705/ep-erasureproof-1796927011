"""Policy engine: classify canary residuals against a versioned policy pack.

The engine is deliberately deterministic. Codex can draft a policy pack or
a retention manifest, but every verdict is a pure function of the hits, the
pack and the app's declared retention basis.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError

from ..config import RetentionDeclaration, RetentionManifest
from ..models import COVERAGE_GAP_ENCODING, FieldType, Verdict, VerdictClass
from ..util import glob_match, new_id, sha256_file

DEFAULT_PACK = "dpdp-2025.1"


class PolicyError(RuntimeError):
    pass


class RetentionRule(BaseModel):
    id: str
    title: str
    citation: str | None = None
    sink: str
    location: str = "*"
    fields: list[FieldType] | None = None
    basis: str
    max_days: int | None = None
    notes: str = ""


class UnknownScope(BaseModel):
    id: str
    sink: str
    location: str = "*"
    reason: str


class PolicyPack(BaseModel):
    id: str
    name: str
    version: str
    updated: str
    disclaimer: str
    erase_rule: str = "DPDP-R8-ERASE"
    erase_citation: str = "DPDP Rules 2025, Rule 8"
    retention_rules: list[RetentionRule] = Field(default_factory=list)
    unknown_scopes: list[UnknownScope] = Field(default_factory=list)


def pack_path(pack_id: str = DEFAULT_PACK) -> Path:
    return Path(__file__).resolve().parent / "packs" / f"{pack_id}.yaml"


def load_policy_pack(pack_id: str = DEFAULT_PACK, explicit_path: str | Path | None = None) -> tuple[PolicyPack, Path]:
    path = Path(explicit_path).resolve() if explicit_path else pack_path(pack_id)
    if not path.exists():
        raise PolicyError(f"Policy pack not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        pack = PolicyPack.model_validate(data)
    except (yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"Invalid policy pack {path}: {exc}") from exc
    return pack, path


def _sink_matches(declared: str, hit: dict[str, Any]) -> bool:
    if declared in ("*", hit.get("kind")):
        return True
    return glob_match(hit.get("sink_key", ""), declared)


def _fields_match(fields: list[FieldType] | None, field_type: str) -> bool:
    if not fields:
        return True
    return field_type in {field.value for field in fields}


def _declaration_matches(declaration: RetentionDeclaration, hit: dict[str, Any]) -> bool:
    return (
        _sink_matches(declaration.sink, hit)
        and glob_match(hit.get("location", ""), declaration.location)
        and _fields_match(declaration.fields, hit.get("field_type", ""))
    )


def _rule_matches(rule: RetentionRule, hit: dict[str, Any]) -> bool:
    return (
        _sink_matches(rule.sink, hit)
        and glob_match(hit.get("location", ""), rule.location)
        and _fields_match(rule.fields, hit.get("field_type", ""))
    )


def _unknown_matches(scope: UnknownScope, hit: dict[str, Any]) -> bool:
    return _sink_matches(scope.sink, hit) and glob_match(hit.get("location", ""), scope.location)


def judge(
    *,
    run_id: str,
    hits: list[dict[str, Any]],
    pack: PolicyPack,
    manifest: RetentionManifest,
) -> list[Verdict]:
    """Classify each residual hit as violation, declared retention or unknown."""
    verdicts: list[Verdict] = []
    for hit in hits:
        if hit.get("matched_encoding") == COVERAGE_GAP_ENCODING:
            sink_key = hit.get("sink_key") or "unknown sink"
            reason = hit.get("redacted_context") or "no details recorded"
            verdicts.append(
                Verdict(
                    id=new_id("verdict"),
                    run_id=run_id,
                    hit_id=hit["id"],
                    cls=VerdictClass.UNKNOWN,
                    rule_id="EP-COVERAGE-GAP",
                    rationale=(
                        f"Sink '{sink_key}' could not be fully verified: {reason}. "
                        "Erasure cannot be confirmed for anything hidden by the "
                        "unscanned region. Never reported as a pass."
                    ),
                    evidence_ids=[hit["id"]],
                )
            )
            continue
        matched_declaration = next(
            (decl for decl in manifest.declarations if _declaration_matches(decl, hit)), None
        )
        if matched_declaration is not None:
            rule_id = matched_declaration.id
            citation = f" ({matched_declaration.citation})" if matched_declaration.citation else ""
            age_note = (
                f" Declared maximum retention: {matched_declaration.max_days} days; "
                "this run proves presence, not age."
                if matched_declaration.max_days
                else ""
            )
            rationale = (
                f"Residual canary matches the app's declared retention basis "
                f"'{matched_declaration.basis}'{citation}.{age_note}"
            )
            verdicts.append(
                Verdict(
                    id=new_id("verdict"),
                    run_id=run_id,
                    hit_id=hit["id"],
                    cls=VerdictClass.DECLARED_RETENTION,
                    rule_id=rule_id,
                    rationale=rationale,
                    evidence_ids=[hit["id"], rule_id],
                )
            )
            continue

        matched_rule = next(
            (rule for rule in pack.retention_rules if _rule_matches(rule, hit)), None
        )
        if matched_rule is not None:
            citation = f" ({matched_rule.citation})" if matched_rule.citation else ""
            rationale = (
                f"Residual canary matches policy pack rule '{matched_rule.title}'{citation}. "
                f"{matched_rule.notes}".strip()
            )
            verdicts.append(
                Verdict(
                    id=new_id("verdict"),
                    run_id=run_id,
                    hit_id=hit["id"],
                    cls=VerdictClass.DECLARED_RETENTION,
                    rule_id=matched_rule.id,
                    rationale=rationale,
                    evidence_ids=[hit["id"], matched_rule.id],
                )
            )
            continue

        matched_scope = next(
            (scope for scope in pack.unknown_scopes if _unknown_matches(scope, hit)), None
        )
        if matched_scope is not None:
            rationale = (
                f"Scope '{matched_scope.id}' is outside what this sandbox can verify: "
                f"{matched_scope.reason} Flagged for humans; never reported as a pass."
            )
            verdicts.append(
                Verdict(
                    id=new_id("verdict"),
                    run_id=run_id,
                    hit_id=hit["id"],
                    cls=VerdictClass.UNKNOWN,
                    rule_id=matched_scope.id,
                    rationale=rationale,
                    evidence_ids=[hit["id"], matched_scope.id],
                )
            )
            continue

        rationale = (
            f"Canary found in {hit.get('sink_key')} at {hit.get('location')} after a "
            f"verified erasure request. No declared retention basis covers this scope. "
            f"Rule {pack.erase_rule} ({pack.erase_citation})."
        )
        verdicts.append(
            Verdict(
                id=new_id("verdict"),
                run_id=run_id,
                hit_id=hit["id"],
                cls=VerdictClass.VIOLATION,
                rule_id=pack.erase_rule,
                rationale=rationale,
                evidence_ids=[hit["id"]],
            )
        )
    return verdicts


def pack_fingerprint(path: Path) -> str:
    return sha256_file(path)
