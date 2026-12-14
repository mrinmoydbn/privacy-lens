from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from privacy_lens.presets import get_presets
from privacy_lens.schemas import Consent, PIISpan, RedactionRequest


def test_presets_are_reproducible_and_cover_three_principals():
    presets = get_presets()
    assert presets == get_presets()
    assert [p.slug for p in presets] == [
        "fintech_kyc_support", "health_insurance_claims", "hr_onboarding_docs"
    ]
    assert {doc.principal_id for doc in presets[2].documents} == {"user_A", "user_B", "user_C"}
    assert len({doc.document_id for p in presets for doc in p.documents}) == 7


def test_consent_uses_half_open_interval_and_aware_datetimes():
    start = datetime(2025, 1, 1, tzinfo=UTC)
    end = start + timedelta(days=1)
    consent = Consent(purpose="kyc", consent_granted_at=start, expires_at=end)
    assert consent.active_at(start)
    assert not consent.active_at(end)
    with pytest.raises(ValidationError):
        Consent(purpose="kyc", consent_granted_at=start, expires_at=start)
    with pytest.raises(ValidationError):
        Consent(purpose="kyc", consent_granted_at=start.replace(tzinfo=None), expires_at=end)


def test_external_input_validation():
    with pytest.raises(ValidationError):
        PIISpan(entity="EMAIL", start=3, end=3, confidence=1)
    with pytest.raises(ValidationError):
        RedactionRequest(principal_id="../user_A", text="example")
