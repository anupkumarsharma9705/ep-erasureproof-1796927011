"""The acceptance rule is deterministic and cannot be bought with a good demo."""

from __future__ import annotations

from erasureproof.fixer import acceptance_verdict


def test_accept_only_when_tests_pass_and_violations_drop() -> None:
    accepted, rationale, error = acceptance_verdict(
        test_status="passed", violations_before=14, violations_after=0
    )
    assert accepted is True
    assert error is None
    assert "14 to 0" in rationale


def test_improvement_with_unavailable_tests_is_rejected() -> None:
    accepted, _, error = acceptance_verdict(
        test_status="unavailable", violations_before=14, violations_after=0
    )
    assert accepted is False
    assert "unavailable" in (error or "")


def test_improvement_with_failed_tests_is_rejected() -> None:
    accepted, _, error = acceptance_verdict(
        test_status="failed", violations_before=14, violations_after=0
    )
    assert accepted is False
    assert "failed" in (error or "")


def test_passing_tests_without_improvement_are_rejected() -> None:
    accepted, _, error = acceptance_verdict(
        test_status="passed", violations_before=14, violations_after=14
    )
    assert accepted is False
    assert error == "violations did not drop"
