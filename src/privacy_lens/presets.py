"""Deterministic example data. All people and records are fictional."""

from datetime import UTC, datetime

from privacy_lens.schemas import Consent, Model, RAGDocument

# Verhoeff multiplication and permutation tables for fixture generation.
_MULTIPLY = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_PERMUTE = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INVERSE = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def _demo_aadhaar(seed: int) -> str:
    # Leading zero is intentional for synthetic examples.
    prefix = f"0{seed:010d}"
    state = 0
    for position, digit in enumerate(reversed(prefix), start=1):
        state = _MULTIPLY[state][_PERMUTE[position % 8][int(digit)]]
    return prefix + str(_INVERSE[state])


class Preset(Model):
    slug: str
    title: str
    documents: tuple[RAGDocument, ...]


def _doc(slug: str, row: int, purpose: str, text: str) -> RAGDocument:
    return RAGDocument(
        document_id=f"{slug}.{row}",
        principal_id=f"user_{'ABC'[row - 1]}",
        consent=Consent(
            purpose=purpose,
            consent_granted_at=datetime(2025, 1, 1, tzinfo=UTC),
            expires_at=datetime(2099, 1, 1, tzinfo=UTC),
        ),
        text=text,
    )


def get_presets() -> tuple[Preset, ...]:
    aadhaar = _demo_aadhaar(7412589630)
    spaced = " ".join(aadhaar[i:i + 4] for i in (0, 4, 8))
    fintech, claims, hr = "fintech_kyc_support", "health_insurance_claims", "hr_onboarding_docs"
    return (
        Preset(slug=fintech, title="Fintech KYC support", documents=(
            _doc(fintech, 1, "kyc_verification", f"Customer: Nila Iyer\n"
                 f"Aadhaar {spaced}; PAN DEMPA1234Q; payment alias nila.demo@oksbi. "
                 "Invoice INV-2026-0324 concerns an overseas remittance reversal."),
            _doc(fintech, 2, "kyc_verification", "Applicant: Samar Kale\n"
                 "IFSC DEMO0000921; email samar@example.invalid. "
                 "Debit card address confirmation is awaiting review."),
        )),
        Preset(slug=claims, title="Health insurance claims", documents=(
            _doc(claims, 1, "claims_processing", "Patient: Riya Sen\n"
                 "Callback +91 90000 05131; claim CLM-2026-488. "
                 "Physiotherapy reimbursement requires a discharge summary."),
            _doc(claims, 2, "claims_processing", "Patient: Dev Jain\n"
                 "Contact dev@example.invalid; review date 2026-06-15. "
                 "Dental surgery preauthorization requires an itemized estimate."),
        )),
        Preset(slug=hr, title="HR onboarding documents", documents=(
            _doc(hr, 1, "employee_onboarding", "Employee: Nila Iyer\n"
                 "PAN DEMPA1234Q. Arrange a monsoon field safety induction in Guwahati."),
            _doc(hr, 2, "employee_onboarding", "Employee: Samar Kale\n"
                 "Contact samar@example.invalid. Schedule forklift warehouse training."),
            _doc(hr, 3, "employee_onboarding", "Employee: Dev Jain\n"
                 "Contact dev@example.invalid. Prepare museum catalogue orientation."),
        )),
    )
