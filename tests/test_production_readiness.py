import json
from math import isfinite
from pathlib import Path
import subprocess
import sys


def test_offline_benchmark_smoke_reports_numeric_metrics():
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "scripts/benchmark.py", "--smoke"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    report = json.loads(result.stdout)
    assert report["rounds"] == 2
    operations = report["operations"]
    assert set(operations) == {"detect", "redact", "rehydrate", "ingest", "query", "erase"}
    for metrics in operations.values():
        assert type(metrics["samples"]) is int and metrics["samples"] >= 2
        for field in ("p50_ms", "p95_ms", "throughput_ops_per_second", "peak_python_mib"):
            value = metrics[field]
            assert type(value) in (int, float) and isfinite(value) and value > 0
        assert metrics["p95_ms"] >= metrics["p50_ms"]
    assert report["external_model_usage"] == {"billed_tokens": 0, "api_cost_usd_per_1000_queries": 0}
