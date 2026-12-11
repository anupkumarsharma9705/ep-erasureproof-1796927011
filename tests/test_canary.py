"""Canary minting and multi-encoding detection."""

from __future__ import annotations

import base64
import hashlib

from erasureproof.canary import CanaryIndex, encode_variants, mint_canaries
from erasureproof.models import FieldType


def test_mint_is_synthetic_and_unique() -> None:
    first = mint_canaries("run_1", "principal_1")
    second = mint_canaries("run_1", "principal_1")
    assert len(first) == len(second)
    assert {canary.id for canary in first}.isdisjoint({canary.id for canary in second})
    email = next(canary for canary in first if canary.field_type is FieldType.EMAIL)
    assert email.value.endswith("@canary.invalid")
    phone = next(canary for canary in first if canary.field_type is FieldType.PHONE)
    assert phone.value.isdigit() and len(phone.value) == 10


def test_encode_variants_include_transformations() -> None:
    value = "Canary.ABC123@Canary.invalid"
    variants = encode_variants(value)
    assert variants["plain"] == value
    assert variants["lower"] == value.lower()
    assert variants["upper"] == value.upper()
    assert variants["base64"] == base64.b64encode(value.encode()).decode()
    assert variants["sha256"] == hashlib.sha256(value.encode()).hexdigest()
    assert "digits_only" not in variants


def test_digits_only_variant_for_phone() -> None:
    variants = encode_variants("+91 99999 12345", digits_only=True)
    assert variants["digits_only"] == "919999912345"


def test_index_finds_plain_and_encoded_values() -> None:
    canaries = mint_canaries("run_1", "principal_1")
    index = CanaryIndex(canaries)
    email = next(canary for canary in canaries if canary.field_type is FieldType.EMAIL)
    phone = next(canary for canary in canaries if canary.field_type is FieldType.PHONE)

    plain = index.search(f"user email is {email.value} and phone {phone.value}")
    assert {match.canary_id for match in plain} == {email.id, phone.id}
    assert all(match.encoding == "plain" for match in plain)

    upper = index.search(f"EMAIL={email.value.upper()}")
    assert any(match.canary_id == email.id for match in upper)

    encoded = base64.b64encode(email.value.encode()).decode()
    encoded_match = index.search(f"blob={encoded}")
    assert any(match.canary_id == email.id for match in encoded_match)


def test_index_redacts_context() -> None:
    canaries = mint_canaries("run_1", "principal_1")
    index = CanaryIndex(canaries)
    email = next(canary for canary in canaries if canary.field_type is FieldType.EMAIL)
    matches = index.search(f"prefix {email.value} suffix")
    assert matches
    assert all(match.canary_id == email.id for match in matches)
    assert any(match.encoding == "plain" for match in matches)
    assert all(email.value not in match.context for match in matches)


def test_index_context_masks_every_canary_on_the_line() -> None:
    canaries = mint_canaries("run_1", "principal_1", [FieldType.EMAIL, FieldType.PHONE])
    index = CanaryIndex(canaries)
    email, phone = canaries
    matches = index.search(f"email={email.value} phone={phone.value}")
    assert {match.canary_id for match in matches} == {email.id, phone.id}
    for match in matches:
        assert email.value not in match.context
        assert phone.value not in match.context
