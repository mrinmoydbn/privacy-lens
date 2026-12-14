"""Deterministic example data. All people and records are fictional."""

from datetime import UTC, datetime

from privacy_lens.schemas import Consent, Model, RAGDocument
from privacy_lens.verhoeff import generate_test_aadhaar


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
    aadhaar = generate_test_aadhaar(7412589630)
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
