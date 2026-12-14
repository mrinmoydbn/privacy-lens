# Privacy Lens failure modes

The observations below were reproduced against the local pipeline using synthetic text and the repository’s fictional HR preset.

## PAN-shaped invoice references are masked

- **Scenario / input pattern** — `Synthetic invoice code DEMPA1234Q` uses a fabricated invoice reference in the shape of a PAN.
- **Observed behavior** — `mask_text` returned `Synthetic invoice code [PAN_REDACTED]` and reported a PAN span.
- **Root cause** — [`detector.py`, `detect_pii`](src/privacy_lens/detector.py) applies the PAN rule in `_RULES` using character positions and boundaries. The rule has no context check for surrounding invoice text.
- **Current guardrail / mitigation** — The pattern limits matching to the expected shape and holder-type letter. The detector benchmark includes this kind of collision.
- **Production upgrade path** — Evaluate a contextual classifier on labeled hard negatives from each domain, and route ambiguous matches for review.

## UPI handles outside the allowlist pass through

- **Scenario / input pattern** — `Synthetic payment alias sandbox@demopay` uses `demopay` as a made-up provider handle.
- **Observed behavior** — `mask_text` returned the input unchanged and reported no spans.
- **Root cause** — [`detector.py`, `detect_pii`](src/privacy_lens/detector.py) requires the suffix to appear in `_UPI_HANDLES`. The synthetic single-label suffix also falls outside the email pattern.
- **Current guardrail / mitigation** — The allowlist limits collisions with ordinary `@`-delimited text and covers common provider handles.
- **Production upgrade path** — Maintain a versioned provider registry and send unknown aliases in payment-labeled fields through a conservative masking or review rule.

## Names without recognized context pass through

- **Scenario / input pattern** — `Synthetic person label: Demo Example` and `Customer: Demo Example` use the same fictional name with different labels.
- **Observed behavior** — The first string passed through unchanged. The second became `Customer: [PERSON_NAME_REDACTED]`.
- **Root cause** — [`detector.py`, `detect_pii`](src/privacy_lens/detector.py) discovers candidate names via `_NAME`, which requires a recognized field label or honorific and a specific title-case pattern.
- **Current guardrail / mitigation** — Once the detector discovers a name, it can also mask repeated mentions in the same message. Structured name fields can use recognized labels before masking.
- **Production upgrade path** — Mask typed name fields at ingestion and evaluate a local multilingual name recognizer on representative free-text samples.

## Synonyms can miss an eligible document

- **Scenario / input pattern** — Ingest the fictional HR preset and search `industrial vehicle lessons` with purpose `employee_onboarding`. The preset describes forklift warehouse training.
- **Observed behavior** — The synonym query returned no hits even though the HR chunks were eligible. `forklift warehouse training` returned `hr_onboarding_docs.2`.
- **Root cause** — [`rag_store.py`, `RagStore._rank`](src/privacy_lens/rag_store.py) combines BM25 with TF-IDF over words and character trigrams from [`retrieval.py`, `TfidfEmbedder.fit`](src/privacy_lens/retrieval.py). These features depend on shared terms or spelling.
- **Current guardrail / mitigation** — Consent filters run before ranking. The console exposes rank information for matches, and users can retry with specific terms from the records.
- **Production upgrade path** — Evaluate a local semantic embedder through the existing interface, and enforce the same consent filter before selecting candidates for either ranker.

## An identifier-only search loses all ranking terms

- **Scenario / input pattern** — Query the HR preset for its fictional contact address `samar@example.invalid` with purpose `employee_onboarding`.
- **Observed behavior** — The HR chunks were eligible and the query returned no hits. Searching the contact’s training topic returned the expected document.
- **Root cause** — [`rag_store.py`, `RagStore.query`](src/privacy_lens/rag_store.py) masks the query. [`retrieval.py`, `words`](src/privacy_lens/retrieval.py) strips the resulting placeholder, so `RagStore._rank` receives an empty term set and returns no hits.
- **Current guardrail / mitigation** — The raw address is removed before ranking, and placeholder-only matches do not reveal which documents contain identifiers.
- **Production upgrade path** — Offer a separate, authorized lookup by opaque record ID with purpose validation and audit logging. Keep identifier-only queries out of the full-text index.

## Every audited operation scans prior audit history

- **Scenario / input pattern** — Run reversible redaction for `qa-user@example.invalid`, then query the fictional HR preset. Record SQL using `sqlite3.Connection.set_trace_callback`.
- **Observed behavior** — Both operations executed `SELECT * FROM audit_logs ORDER BY id` before appending their event.
- **Root cause** — [`audit.py`, `AuditLog.append`](src/privacy_lens/audit.py) calls `_verify`, which walks the entire chain. [`firewall.py`, `Firewall.query`](src/privacy_lens/firewall.py) holds a write transaction across retrieval and the audit append.
- **Current guardrail / mitigation** — Operations and their audit events commit together. Failed verification rolls the operation back.
- **Production upgrade path** — Use independently stored signed checkpoints and verify the chain from the latest trusted checkpoint on the request path. Run full historical verification separately against protected storage.

## Losing the installation key blocks database startup

- **Scenario / input pattern** — Keep a copy of a synthetic installation’s `firewall.sqlite` and remove `local.key` from that copy.
- **Observed behavior** — Opening the copy raised `RuntimeError` with `local key file is missing`.
- **Root cause** — [`firewall.py`, `_local_seed`](src/privacy_lens/firewall.py) checks the key file against a fingerprint stored in SQLite. `Firewall.__init__` uses its seed to derive the vault and certificate signing keys.
- **Current guardrail / mitigation** — Startup fails closed if a database with a recorded fingerprint has a missing or mismatched key. Restore the matching key through a protected recovery process.
- **Production upgrade path** — Use managed key storage with versioning, access controls, and regularly exercised recovery procedures.

## Erasure leaves pre-existing snapshots accessible

- **Scenario / input pattern** — Copy the idle synthetic installation directory, then erase `user_B` in the live store. Reopen the snapshot and search `forklift warehouse training` or rehydrate a token for `qa-user@example.invalid` created before erasure.
- **Observed behavior** — The live certificate verified and the live query returned no hits. The pre-erasure copy returned `hr_onboarding_docs.2` and recovered the synthetic address when opened with its original key.
- **Root cause** — [`rag_store.py`, `RagStore.erase_principal`](src/privacy_lens/rag_store.py) deletes rows and probes the current database. `RagStore.verify_certificate` validates the signature over that operation’s fields.
- **Current guardrail / mitigation** — The active store deletes the principal’s vault key and rows transactionally. Keep backup access restricted and apply erasure records before any restore is served.
- **Production upgrade path** — Track snapshot retention and deletion independently, enforce erasure replay during restores, and design principal-level key destruction across replicas and archived data.
