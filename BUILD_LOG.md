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
