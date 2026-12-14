"""Hand-labeled synthetic support messages and hard negative examples."""

from privacy_lens.presets import get_presets
from privacy_lens.schemas import Entity as E
from privacy_lens.verhoeff import generate_test_aadhaar

_PLAIN = generate_test_aadhaar(6840251937)
_HYPHENATED = "-".join(_PLAIN[i:i + 4] for i in (0, 4, 8))
_BAD = _PLAIN[:-1] + str((int(_PLAIN[-1]) + 1) % 10)
_FINTECH, _CLAIMS, _HR = get_presets()
_SPACED = _FINTECH.documents[0].text.split("Aadhaar ", 1)[1].split(";", 1)[0]

BENCHMARK = (
    (_FINTECH.documents[0].text, (
        (E.PERSON_NAME, "Nila Iyer"), (E.AADHAAR, _SPACED), (E.PAN, "DEMPA1234Q"),
        (E.UPI_ID, "nila.demo@oksbi"),
    )),
    (_FINTECH.documents[1].text, (
        (E.PERSON_NAME, "Samar Kale"), (E.IFSC, "DEMO0000921"), (E.EMAIL, "samar@example.invalid"),
    )),
    (_CLAIMS.documents[0].text, ((E.PERSON_NAME, "Riya Sen"), (E.IN_PHONE, "+91 90000 05131"))),
    (_CLAIMS.documents[1].text, ((E.PERSON_NAME, "Dev Jain"), (E.EMAIL, "dev@example.invalid"))),
    (_HR.documents[0].text, ((E.PERSON_NAME, "Nila Iyer"), (E.PAN, "DEMPA1234Q"))),
    (_HR.documents[1].text, ((E.PERSON_NAME, "Samar Kale"), (E.EMAIL, "samar@example.invalid"))),
    (_HR.documents[2].text, ((E.PERSON_NAME, "Dev Jain"), (E.EMAIL, "dev@example.invalid"))),
    (f"Branch KYC desk recorded {_PLAIN} and assigned appointment SLOT-0914.", ((E.AADHAAR, _PLAIN),)),
    (f"Patient: Mei D'Souza\nSend claim consent form for {_HYPHENATED}.", (
        (E.PERSON_NAME, "Mei D'Souza"), (E.AADHAAR, _HYPHENATED),
    )),
    ("Reverse transfer to swati-demo@ybl or ask swati-demo@payments.example.invalid.", (
        (E.UPI_ID, "swati-demo@ybl"), (E.EMAIL, "swati-demo@payments.example.invalid"),
    )),
    ("Please check nominee PAN TSTHA8421S and branch IFSC TEST00A1B2C.", (
        (E.PAN, "TSTHA8421S"), (E.IFSC, "TEST00A1B2C"),
    )),
    ("For claim CLM/2026/0163, the clinic can call 9000005129 or +919000005128.", (
        (E.IN_PHONE, "9000005129"), (E.IN_PHONE, "+919000005128"),
    )),
    ("Refund desk: 0091-90000-05130 or billing+demo@example.invalid.", (
        (E.IN_PHONE, "0091-90000-05130"), (E.EMAIL, "billing+demo@example.invalid"),
    )),
    ("UPI slip lists claims-demo@okhdfcbank, demo42@ibl and fallback demo@upi.", (
        (E.UPI_ID, "claims-demo@okhdfcbank"), (E.UPI_ID, "demo42@ibl"), (E.UPI_ID, "demo@upi"),
    )),
    ("Please ask Dr. Anu Rao to validate IFSC TEST0CLM001 for the provider.", (
        (E.PERSON_NAME, "Anu Rao"), (E.IFSC, "TEST0CLM001"),
    )),
    ("Use DEMPA1234Q@example.invalid to file the synthetic case.", (
        (E.EMAIL, "DEMPA1234Q@example.invalid"),
    )),
    (f"Order {_BAD} was posted on 2026-07-10 and appears on invoice INV-2026-0324.", ()),
    (f"Tracking reference {_BAD[:4]}-{_BAD[4:8]}-{_BAD[8:]} is for a returned card.", ()),
    ("Invoice DEMAQ1234R has status pending; route to TEST10A1B2C.", ()),
    ("Agent alias help@unknown-handle is a chat nickname. Docket ABC20261209 is closed.", ()),
    ("Refund request 1234567890 refers to policy CLM/26/5571 and extension 4120.", ()),
    ("Consent reviewed 12-12-2026. Follow up on ticket A9000005129Z tomorrow.", ()),
    ("Annual limits apply to cataract claims raised after March 2026.", ()),
    ("Employee files contain only reference EX-NP/26 and branch label TESTOCLM001.", ()),
)
