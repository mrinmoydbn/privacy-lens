from pathlib import Path

from streamlit.testing.v1 import AppTest

_UI = Path(__file__).resolve().parents[1] / "src" / "privacy_lens" / "ui.py"


def _app():
    app = AppTest.from_file(str(_UI), default_timeout=25).run()
    assert not app.exception
    return app


def test_ui_playground_and_benchmark():
    app = _app()
    assert [tab.label for tab in app.tabs] == [
        "PII Playground", "Retrieval & Erasure", "Detector Benchmark", "Audit Ledger"
    ]
    app.button(key="load_banking").click().run()
    assert "DEMPA1234Q" in app.text_area(key="prompt_text").value
    app.button(key="redact_demo").click().run()
    assert not app.exception
    assert "<AADHAAR_" in app.code[0].value and "DEMPA1234Q" not in app.code[0].value
    assert "DEMPA1234Q" in app.code[2].value
    app.button(key="load_healthcare").click().run()
    assert "Physiotherapy" in app.text_area(key="prompt_text").value
    app.button(key="run_benchmark").click().run()
    assert not app.exception
    assert any(metric.label == "Structured precision" and metric.value == "96.15%" for metric in app.metric)
    assert len(app.get("plotly_chart")) == 2


def test_ui_erasure_certificate_and_sandbox_only_tamper():
    app = _app()
    app.button(key="rag_ingest").click().run()
    assert not app.exception
    app.selectbox(key="rag_purpose").select("marketing")
    app.button(key="rag_search").click().run()
    assert not app.exception
    assert any(metric.label == "Blocked by consent or purpose" and metric.value == "3" for metric in app.metric)
    app.selectbox(key="rag_purpose").select("employee_onboarding")
    app.button(key="rag_search").click().run()
    assert any(metric.label == "Retrieval hits" and metric.value == "1" for metric in app.metric)
    app.button(key="erase_principal").click().run()
    assert not app.exception
    assert any(metric.label == "Principal hits before erasure" and metric.value == "1" for metric in app.metric)
    assert any(metric.label == "Principal hits after erasure" and metric.value == "0" for metric in app.metric)
    assert len(app.get("download_button")) == 1
    service = app.session_state["firewall_store"]
    before = service.audit.recent()
    app.button(key="tamper_demo").click().run()
    assert not app.exception
    assert any(f"Sandbox mutation detected at row {before[0].id}" in warning.value for warning in app.warning)
    assert service.audit.recent() == before
    app.button(key="verify_audit").click().run()
    assert any("Verified" in message.value for message in app.success)
