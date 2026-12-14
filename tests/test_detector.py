import random

import pytest

from privacy_lens.detector import detect_pii, evaluate_detector
from privacy_lens.schemas import Entity
from privacy_lens.verhoeff import generate_test_aadhaar, valid_checksum


def test_verhoeff_known_answer_and_validation():
    assert valid_checksum("2363")
    assert not valid_checksum("2364")
    assert not valid_checksum("")
    assert not valid_checksum("２３６３")
    with pytest.raises(ValueError):
        generate_test_aadhaar(10**10)


@pytest.mark.parametrize("separator", ["", " ", "-"])
def test_detects_checksum_valid_aadhaar_formats(separator):
    value = generate_test_aadhaar(9327164963)
    formatted = separator.join(value[start:start + 4] for start in (0, 4, 8))
    text = f"Aadhaar: {formatted}."
    assert [(s.entity, text[s.start:s.end]) for s in detect_pii(text)] == [
        (Entity.AADHAAR, formatted),
    ]


def test_invalid_checksum_order_and_tracking_numbers_have_zero_aadhaar_false_positives():
    rng = random.Random(1469)
    invalid = []
    while len(invalid) < 500:
        digits = str(rng.randrange(10**11, 10**12))
        if not valid_checksum(digits):
            invalid.append(digits)
    for digits in invalid:
        parts = [digits[i:i + 4] for i in (0, 4, 8)]
        for separator in ("", " ", "-"):
            assert all(s.entity != Entity.AADHAAR for s in detect_pii("Order #" + separator.join(parts)))


def test_longest_address_span_wins_and_validates_upi_handles():
    text = "DEMPA1234Q@ybl; DEMPA1234Q@ybl.example.invalid; nick@unknown-handle"
    assert [(s.entity, text[s.start:s.end]) for s in detect_pii(text)] == [
        (Entity.UPI_ID, "DEMPA1234Q@ybl"),
        (Entity.EMAIL, "DEMPA1234Q@ybl.example.invalid"),
    ]


def test_indian_structured_pii_benchmark_gate():
    report = evaluate_detector()
    assert report.documents == 24
    assert report.structured.precision >= .95
    assert report.structured.recall >= .95
    assert report.latency_ms_per_document > 0
    assert all(score.true_positives > 0 for score in report.per_entity.values())
