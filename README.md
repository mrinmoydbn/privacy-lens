# Privacy Lens

Privacy Lens is a CPU-only demo of Indian PII detection, prompt redaction, and consent-aware document retrieval with verifiable erasure. It includes a standalone Streamlit console, a FastAPI service, and fictional fintech, health insurance, and HR records. Runtime use requires zero external API keys, network calls to model providers, or model downloads. The console simulates its model reply locally.

## Run on Windows

Use Python 3.11 or newer and run these commands from the repository root.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
```

Launch the console from PowerShell.

```powershell
.\.venv\Scripts\python.exe -m streamlit run src/privacy_lens/ui.py --server.address 127.0.0.1 --server.port 8501
```

Launch the API in a separate PowerShell window.

```powershell
.\.venv\Scripts\python.exe -m uvicorn privacy_lens.api:app --host 127.0.0.1 --port 8000 --no-access-log
```

Open [the console](http://127.0.0.1:8501) or [the API reference](http://127.0.0.1:8000/docs). The API stores data and its installation key in `.privacy-lens/` by default. Set `$env:PRIVACY_LENS_HOME` before launch for another local location. Keep the SQLite file and `local.key` private and keep the API bound to loopback. It uses a single-operator trust model with no account authentication.

For Streamlit Community Cloud, choose `src/privacy_lens/ui.py` as the entry point. The console calls the core directly and provisions a temporary SQLite store per browser session. Public demos are for synthetic data. [Community Cloud deployment guide](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy)

## Docker Quickstart

With Docker and the Compose plugin installed, run from the repository root.

```sh
docker compose up --build
docker compose ps
```

Run `docker compose ps` in another terminal to see health status. Compose publishes both services on loopback. The API keeps its SQLite database and installation key together in the `api-data` volume. The UI keeps its own temporary store per browser session. [Streamlit console](http://127.0.0.1:8501) · [FastAPI reference](http://127.0.0.1:8000/docs)

Local verification parsed the Dockerfile, validated Compose against its schema, and checked both health endpoints with the apps running directly. Docker Desktop and the Docker CLI were absent on the verification machine, so the image build remains unverified. [Failure modes and guardrail boundaries](FAILURE_MODES.md)

## Try the erasure workflow

1. Load the banking or healthcare example in **PII Playground**. Redact it, then inspect the highlighted input, outbound prompt, simulated reply, and local rehydration.
2. In **Retrieval & Erasure**, ingest **HR onboarding documents**. Search the prefilled query under `employee_onboarding` to find `user_A`. Run it under `marketing` to see the consent gate block all three chunks.
3. Switch back to `employee_onboarding` and erase `user_A`. The principal's hit count drops from one to zero. Download the JSON certificate and search for `forklift warehouse` or `museum catalogue` to see the other principals' records.
4. In **Audit Ledger**, verify the live chain. Run **Simulate DB Tampering** to see which row the verifier flags in an isolated database copy.

## How it works

| Component | Behavior |
| --- | --- |
| Detector | Verhoeff-checked Aadhaar, strict PAN and IFSC formats, a UPI provider allowlist, Indian mobile numbers, emails, and contextual names. Span offsets refer to the original text. Aadhaar examples have valid checksums and intentionally use a leading zero. |
| Vault | Fernet wraps per-principal keys and encrypts the raw values. Stable tokens are scoped to each principal and key lifetime. Irreversible mode masks Aadhaar to its final four digits and uses type placeholders for other detected values. |
| Retrieval | SQLite stores masked chunks. An exact purpose match and an active consent interval are required before either ranker sees a chunk. Local word and character TF-IDF cosine similarity and BM25 scores are fused with reciprocal rank fusion. The embedder interface supports a replacement without changing consent enforcement. |
| Erasure | A single transaction removes the principal's chunks, token mappings, and wrapped vault key. Both rankers build disposable indexes from the current SQLite snapshot. The verifier probes retrieval after deletion and the certificate signs the counts and timestamp with HMAC-SHA256. |
| Audit | A SHA-256 chain covers event fields, row IDs, and UTC retention timestamps. The verifier checks each preceding hash and a recorded chain tip. The API and console write operation summaries and their audit events in the same transaction. |

The benchmark measures exact span and type matches across 24 synthetic messages. Structured results exclude contextual names.

| Measure | Result |
| --- | ---: |
| Structured precision | 96.15% |
| Structured recall | 100.00% |
| Structured F1 | 98.04% |
| Structured true positives / false positives / false negatives | 25 / 1 / 0 |
| Invalid-checksum Aadhaar matches | 0 of 1,500 |

A synthetic invoice with a valid PAN shape accounts for the false positive. The live benchmark reports per-entity scores and measured milliseconds per document. Detection is heuristic, so use its results as a review aid for free-form text and identifiers outside the supported formats.

### HTTP routes

| Method and route | Purpose |
| --- | --- |
| `GET /health`, `GET /presets` | Readiness and synthetic records |
| `POST /redact`, `POST /rehydrate` | Mask or tokenize a prompt and restore a principal's tokens locally |
| `POST /rag/ingest`, `POST /rag/query` | Ingest masked documents and query by purpose |
| `DELETE /principals/{principal_id}/erase` | Erase the principal and return the signed certificate |
| `GET /audit/logs`, `GET /audit/verify` | Inspect event history and verify its integrity |
| `GET /benchmark` | Run the detector evaluation |

The signing key stays local to the installation. Use `Firewall(path).rag.verify_certificate(certificate)` with a parsed `DeletionCertificate` to verify an exported certificate on that installation. Use opaque principal and document IDs because those fields are SQLite metadata. The certificate covers the active store. Backups, filesystem snapshots, external copies, browser input, and exported files fall outside its scope. An administrator with full database control can rebuild the unkeyed ledger and its stored tip, so production use would need an independently protected anchor.

## Performance & Cost Profile

After installing `requirements.txt`, run `python scripts/benchmark.py` from the repository root for JSON output. Add `--smoke` for a shorter run. The profile below used Windows 11, Python 3.14.6, and 50 timed fixture cycles per operation. [Benchmark script](scripts/benchmark.py)

| Local operation | Samples | p50 (ms) | p95 (ms) | Ops/s | Peak Python MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Detect one document | 350 | 0.263 | 0.613 | 3,207.18 | 0.0055 |
| Redact one prompt with an existing vault key | 350 | 27.906 | 33.222 | 35.82 | 0.0094 |
| Rehydrate one local reply | 350 | 34.939 | 47.290 | 27.73 | 0.0075 |
| Re-ingest one preset batch | 150 | 44.463 | 52.332 | 22.21 | 0.0084 |
| Query the preset corpus | 200 | 47.527 | 88.123 | 18.84 | 0.0452 |
| Erase one principal | 50 | 55.052 | 67.420 | 17.71 | 0.0312 |

Timings cover serial in-process calls with a temporary SQLite store and a growing audit ledger. The query mix includes a consent-denied request. Erasure fixture resets occur outside timing. Throughput uses summed call times. Peak memory is the largest `tracemalloc` peak per call in a separate fixture cycle and covers Python allocations only.

The run used **0 billed model tokens** and incurred **$0 in model API charges per 1,000 queries**. The app runs offline and simulates replies locally, so no provider pricing assumption applies.

## India DPDP context

The commencement notifications schedule core processing obligations, the right to correction and erasure under Section 12, and Rule 6 safeguards for **May 2027**, eighteen months after publication. Section 12 allows retention where necessary for the specified purpose or compliance with law. [Act commencement notification](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf) · [DPDP Act, 2023](https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf) · [DPDP Rules, 2025](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf)

Rule 6(1)(e) specifies a one-year retention period for relevant security logs and personal data unless another law requires otherwise. This demo records a 365-day deadline and preserves its linked ledger for inspection. Retention decisions, lawful holds, and expiry-based disposal require an operating policy beyond the demo. The ledger can retain an opaque principal ID and erasure counts even after the RAG and vault records are gone. [Rule 6, official Gazette](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf#page=26)
