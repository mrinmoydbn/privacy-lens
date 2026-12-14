# Build log

## 1. Scaffold, schemas, and synthetic presets

- Added validated request and result models and seven fictional records across fintech, health insurance, and HR.
- Added `src/privacy_lens/__init__.py`, `schemas.py`, `presets.py`, `tests/test_presets_and_schemas.py`, and the packaging, setup, and ignore files.
- `pytest -v` passed all 3 tests on Windows with Python 3.14.6.
- Checked stable document IDs, three separate principals, invalid text spans, and consent expiry at the exact boundary. Synthetic Aadhaar examples use a leading zero and a computed checksum.
