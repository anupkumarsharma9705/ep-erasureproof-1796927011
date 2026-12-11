"""Canary minting and multi-encoding detection.

A canary is a unique, synthetic value that can never belong to a real
person: emails end in the reserved ``.invalid`` TLD, names carry a
``Canary`` marker, and the sandbox blocks outbound traffic so phone-like
values can never be dialled.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets
from dataclasses import dataclass
from urllib.parse import quote

from .models import Canary, CanaryMatch, FieldType
from .util import redact_context

DEFAULT_FIELDS: tuple[FieldType, ...] = (
    FieldType.EMAIL,
    FieldType.NAME,
    FieldType.PHONE,
    FieldType.ADDRESS,
)

SUPPORTED_FIELDS: tuple[FieldType, ...] = (
    FieldType.EMAIL,
    FieldType.NAME,
    FieldType.PHONE,
    FieldType.ADDRESS,
    FieldType.PAN,
    FieldType.FREE_TEXT,
)


def _digit_nonce(length: int) -> str:
    return "".join(secrets.choice("0123456789") for _ in range(length))


def _value_for(field: FieldType, nonce: str) -> str:
    match field:
        case FieldType.EMAIL:
            return f"canary.{nonce}@canary.invalid"
        case FieldType.NAME:
            return f"Canariana {nonce[:4].upper()} Testperson {nonce[4:].upper()}"
        case FieldType.PHONE:
            return "99999" + _digit_nonce(5)
        case FieldType.ADDRESS:
            return f"{nonce[:6]} Canary Lane, Testville, TS 000{nonce[:3]}"
        case FieldType.PAN:
            return f"ZZZPZ{nonce[:4].upper()}Z"
        case FieldType.FREE_TEXT:
            return f"CANARY-{nonce.upper()}"
    raise ValueError(f"unsupported canary field: {field}")


def encode_variants(value: str, *, digits_only: bool = False) -> dict[str, str]:
    """Return every representation a sink might store or transmit.

    ``digits_only`` is opt-in because stripping punctuation from an email
    local part can create accidental numeric needles.
    """
    raw = value.encode("utf-8")
    variants: dict[str, str] = {
        "plain": value,
        "lower": value.lower(),
        "upper": value.upper(),
        "url": quote(value, safe=""),
        "json": json.dumps(value)[1:-1],
        "html": html.escape(value),
        "base64": base64.b64encode(raw).decode("ascii"),
        "base64url": base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha1": hashlib.sha1(raw, usedforsecurity=False).hexdigest(),
        "md5": hashlib.md5(raw, usedforsecurity=False).hexdigest(),
    }
    if digits_only and any(ch.isdigit() for ch in value):
        digits = "".join(ch for ch in value if ch.isdigit())
        if len(digits) >= 6:
            variants["digits_only"] = digits
    # Drop duplicates (case-insensitive values produce identical variants)
    # while keeping the first, most specific name.
    unique: dict[str, str] = {}
    seen: set[str] = set()
    for name, encoded in variants.items():
        if not encoded or encoded in seen:
            continue
        unique[name] = encoded
        seen.add(encoded)
    return unique


def mint_canaries(
    run_id: str,
    principal_id: str,
    fields: tuple[FieldType, ...] | list[FieldType] | None = None,
) -> list[Canary]:
    """Mint one canary per field type for a synthetic principal."""
    chosen = tuple(fields) if fields else DEFAULT_FIELDS
    canaries: list[Canary] = []
    used_nonces: set[str] = set()
    for field in chosen:
        if field not in SUPPORTED_FIELDS:
            raise ValueError(f"unsupported canary field: {field}")
        nonce = secrets.token_hex(4)
        while nonce in used_nonces:
            nonce = secrets.token_hex(4)
        used_nonces.add(nonce)
        value = _value_for(field, nonce)
        canaries.append(
            Canary(
                id=f"can_{field.value}_{nonce}",
                run_id=run_id,
                principal_id=principal_id,
                field_type=field,
                value=value,
                encodings=encode_variants(value, digits_only=field is FieldType.PHONE),
            )
        )
    return canaries


@dataclass(frozen=True)
class Needle:
    text: str
    canary_id: str
    encoding: str


class CanaryIndex:
    """Fast multi-pattern search over all canary encodings."""

    def __init__(self, canaries: list[Canary]):
        self.canaries = {canary.id: canary for canary in canaries}
        self.values_by_field: dict[FieldType, str] = {
            canary.field_type: canary.value for canary in canaries
        }
        needles: list[Needle] = []
        seen: set[str] = set()
        for canary in canaries:
            for encoding, text in canary.encodings.items():
                if len(text) < 5 or not text.strip():
                    continue
                if text in seen:
                    continue
                seen.add(text)
                needles.append(Needle(text=text, canary_id=canary.id, encoding=encoding))
        self.needles = sorted(needles, key=lambda needle: len(needle.text), reverse=True)
        # Every encoding for the run, used to mask any other canary that shares
        # a context line. A snippet must not reveal a second canary in clear.
        self.all_encodings: tuple[str, ...] = tuple(
            dict.fromkeys(
                text
                for canary in canaries
                for text in canary.encodings.values()
                if len(text) >= 5 and text.strip()
            )
        )

    def search(self, text: str, *, max_matches: int = 200) -> list[CanaryMatch]:
        """Return one match per (canary, encoding) with its first position."""
        if not text or not self.needles:
            return []
        found: dict[tuple[str, str], int] = {}
        for needle in self.needles:
            start = 0
            while True:
                index = text.find(needle.text, start)
                if index < 0:
                    break
                key = (needle.canary_id, needle.encoding)
                if key not in found:
                    found[key] = index
                    if len(found) >= max_matches:
                        break
                start = index + len(needle.text)
            if len(found) >= max_matches:
                break
        matches: list[CanaryMatch] = []
        for (canary_id, encoding), index in sorted(found.items(), key=lambda item: item[1]):
            snippet = redact_context(text, self.all_encodings, anchor=index)
            matches.append(
                CanaryMatch(
                    canary_id=canary_id,
                    encoding=encoding,
                    index=index,
                    context=snippet,
                )
            )
        return matches

    def values(self) -> dict[str, str]:
        return {field.value: value for field, value in self.values_by_field.items()}
