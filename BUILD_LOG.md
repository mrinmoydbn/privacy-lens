# Build log

## 1. Scaffold, schemas, and synthetic presets

- Added validated request and result models and seven fictional records across fintech, health insurance, and HR.
- Added `src/privacy_lens/__init__.py`, `schemas.py`, `presets.py`, `tests/test_presets_and_schemas.py`, and the packaging, setup, and ignore files.
- `pytest -v` passed all 3 tests on Windows with Python 3.14.6.
- Checked stable document IDs, three separate principals, invalid text spans, and consent expiry at the exact boundary. Synthetic Aadhaar examples use a leading zero and a computed checksum.

## 2. Indian identifier detector

- Added `detector.py`, `verhoeff.py`, `benchmark.py`, and `tests/test_detector.py`. Presets now share the checksum implementation.
- `pytest -v` passed all 10 tests. Across 24 labeled messages, structured precision was 96.15%, recall was 100%, and F1 was 98.04% (25 true positives, one false positive, zero false negatives).
- Checked three Aadhaar formats and 500 invalid checksums in each format, with zero invalid Aadhaar matches. Checked that email and UPI spans take precedence over identifiers inside their local parts. An invoice ID with a valid PAN shape was conservatively redacted.

## 3. Encrypted prompt vault

- Added `storage.py`, `vault.py`, and `tests/test_vault.py`. The vault replaces detected values with principal-scoped tokens and stores the values under wrapped per-principal Fernet keys.
- `pytest -v` passed all 15 tests. Round trips preserved the original text and the database byte check found none of the original detected values.
- Checked repeat values, literal token text, cross-principal isolation, irreversible masks, wrong keys, and removal of both mappings and the wrapped key. Recreating a principal generates a new key so earlier tokens stay unusable.

## 4. Consent-aware retrieval and erasure

- Added `retrieval.py`, `rag_store.py`, and `tests/test_rag_erasure.py`. SQLite keeps masked chunks. The two CPU-only rankers index the same eligible snapshot after purpose and consent filtering.
- `pytest -v` passed all 19 tests. The erasure proof found user A through exact keywords and a vector-only query before deletion. After deletion, neither ranker indexed user A, both other users retained their original chunks, and the signed certificate verified.
- Checked expired and future consent, replacement of long documents, repeated erasure, and rollback of chunk and vault deletion if the verification probe fails.

## 5. Audit chain and FastAPI

- Added `audit.py`, `firewall.py`, `api.py`, and `tests/test_audit_and_api.py`. The API writes operation counts to a linked audit ledger and records a 365-day retention deadline on each row.
- `pytest -v` passed all 22 tests. A direct SQLite change to row 2 was reported as row 2. A missing tail row was detected as well.
- Checked each API route, stable keys across restarts, errors that omit request data, and rollback of erasure when the ledger is damaged. Tests use Starlette's HTTPX2 test transport to avoid deprecation warnings.

## 6. Streamlit console and final verification

- Added `ui.py`, `.streamlit/config.toml`, and `tests/test_ui_smoke.py`. Four tabs cover the prompt playground, consent and erasure, the live benchmark, and the audit ledger.
- The complete `pytest -v` suite passed all 24 tests on Windows with Python 3.14.6. Browser checks confirmed the banking playground and both Plotly charts. The FastAPI launch returned healthy and served the benchmark over loopback.
- The console uses a temporary database for each session. The erasure test saw the selected principal's hits drop from one to zero. The tamper demo identified the changed row in a copy while the live ledger continued to verify.
- Checked that repeating a detected contextual name without its label still redacts it. The core is 1,539 lines. The README records launch commands, scope, metrics, and the May 2027 DPDP context.
