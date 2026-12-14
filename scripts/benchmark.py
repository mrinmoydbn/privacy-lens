"""Measure the local Privacy Lens pipeline using only built-in synthetic presets."""

import argparse
from collections.abc import Callable
from functools import partial
import json
from math import ceil
import platform
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
import tracemalloc

from privacy_lens.detector import detect_pii
from privacy_lens.firewall import Firewall
from privacy_lens.presets import get_presets
from privacy_lens.rag_store import IngestRequest
from privacy_lens.schemas import RedactionRequest, RehydrationRequest, SearchRequest


def measure(
    operations: tuple[Callable[[], object], ...],
    rounds: int,
    prepare: Callable[[], None] | None = None,
) -> dict[str, int | float]:
    durations = []
    for cycle in range(rounds + 1):
        for operation in operations:
            if prepare is not None:
                prepare()
            start = perf_counter_ns()
            operation()
            elapsed = perf_counter_ns() - start
            if cycle > 0:
                durations.append(elapsed)

    # Trace one separate fixture cycle so allocation tracking cannot skew latency.
    peak_bytes = 0
    for operation in operations:
        if prepare is not None:
            prepare()
        tracemalloc.start()
        try:
            operation()
            peak_bytes = max(peak_bytes, tracemalloc.get_traced_memory()[1])
        finally:
            tracemalloc.stop()

    durations.sort()
    return {
        "samples": len(durations),
        "p50_ms": median(durations) / 1e6,
        "p95_ms": durations[ceil(.95 * len(durations)) - 1] / 1e6,
        "throughput_ops_per_second": len(durations) * 1e9 / sum(durations),
        "peak_python_mib": peak_bytes / (1024 ** 2),
    }


def run(rounds: int) -> dict[str, object]:
    presets = get_presets()
    documents = tuple(doc for preset in presets for doc in preset.documents)
    prompts = tuple(RedactionRequest(text=doc.text, principal_id=doc.principal_id) for doc in documents)
    batches = tuple(IngestRequest(documents=preset.documents) for preset in presets)
    queries = (
        SearchRequest(query="overseas remittance reversal", purpose="kyc_verification"),
        SearchRequest(query="physiotherapy reimbursement", purpose="claims_processing"),
        SearchRequest(query="forklift warehouse training", purpose="employee_onboarding"),
        SearchRequest(query="forklift warehouse training", purpose="marketing"),
    )

    with TemporaryDirectory(prefix="privacy-lens-benchmark-") as directory:
        service = Firewall(directory)
        for batch in batches:
            service.ingest(batch)
        replies = tuple(
            RehydrationRequest(text=service.redact(prompt).redacted_text, principal_id=prompt.principal_id)
            for prompt in prompts
        )

        erase_prompt = prompts[-1]
        erase_batch = IngestRequest(documents=(documents[-1],))

        def prepare_erasure() -> None:
            service.ingest(erase_batch)
            service.redact(erase_prompt)

        operations = {
            "detect": measure(tuple(partial(detect_pii, doc.text) for doc in documents), rounds),
            "redact": measure(tuple(partial(service.redact, prompt) for prompt in prompts), rounds),
            "rehydrate": measure(tuple(partial(service.rehydrate, reply) for reply in replies), rounds),
            "ingest": measure(tuple(partial(service.ingest, batch) for batch in batches), rounds),
            "query": measure(tuple(partial(service.query, query) for query in queries), rounds),
            "erase": measure((partial(service.erase, erase_prompt.principal_id),), rounds, prepare_erasure),
        }

    # No model runs in this workflow, so provider-billed usage is structurally zero.
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "rounds": rounds,
        "operations": operations,
        "external_model_usage": {"billed_tokens": 0, "api_cost_usd_per_1000_queries": 0},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true", help="time two fixture cycles for a quick check")
    args = parser.parse_args()
    print(json.dumps(run(rounds=2 if args.smoke else 50), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
