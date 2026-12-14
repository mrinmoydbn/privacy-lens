"""Standalone Streamlit console. Each browser session owns a demo store."""

from contextlib import closing
from html import escape
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from weakref import finalize

import plotly.graph_objects as go
import streamlit as st

from privacy_lens.audit import AuditLog
from privacy_lens.detector import BenchmarkReport, evaluate_detector
from privacy_lens.firewall import Firewall
from privacy_lens.presets import Preset, get_presets
from privacy_lens.rag_store import IngestRequest, SearchSummary
from privacy_lens.schemas import (
    AuditVerification, PIISpan, RedactionMode, RedactionRequest, RehydrationRequest, SearchRequest,
)
from privacy_lens.storage import Database

_PRESETS = {preset.slug: preset for preset in get_presets()}
_HR = "hr_onboarding_docs"
_EXAMPLE_QUERY = {
    "fintech_kyc_support": "overseas remittance reversal",
    "health_insurance_claims": "physiotherapy reimbursement",
    _HR: "monsoon field safety induction",
}
_STYLES = """
<style>
    .pl-highlight { white-space: pre-wrap; overflow-wrap: anywhere; line-height: 1.85;
        padding: 0.9rem 1rem; border: 1px solid #CBDDD9; border-radius: 0.6rem;
        background: #F2F7F6; color: #132D2A; }
    .pl-highlight mark { color: #183D35; background: #C4E7DC; border-radius: 0.22rem;
        padding: 0.12rem 0.25rem; font-weight: 600; }
</style>
"""


def _service() -> Firewall:
    if "firewall_store" not in st.session_state:
        sandbox = TemporaryDirectory(prefix="privacy-lens-")
        store = Firewall(sandbox.name)
        finalize(store, sandbox.cleanup)
        st.session_state.firewall_store = store
    return st.session_state.firewall_store


def _highlight(text: str, spans: tuple[PIISpan, ...]) -> str:
    segments = ['<div class="pl-highlight">']
    start = 0
    for span in spans:
        segments.append(escape(text[start:span.start]))
        value = escape(text[span.start:span.end])
        segments.append(f'<mark title="{span.entity}">{value}</mark>')
        start = span.end
    segments.extend((escape(text[start:]), "</div>"))
    return "".join(segments)


def _load_prompt(preset: Preset) -> None:
    st.session_state.prompt_text = preset.documents[0].text


def _playground(service: Firewall) -> None:
    st.subheader("Live PII firewall")
    banking, insurance, _ = st.columns([1, 1, 2])
    with banking:
        st.button("Load banking example", key="load_banking", on_click=_load_prompt,
                  args=(_PRESETS["fintech_kyc_support"],))
    with insurance:
        st.button("Load healthcare example", key="load_healthcare", on_click=_load_prompt,
                  args=(_PRESETS["health_insurance_claims"],))

    prompt = st.text_area("Prompt text", key="prompt_text", height=160, max_chars=100_000)
    principal, settings = st.columns([1, 2])
    with principal:
        owner = st.selectbox("Vault principal", ("user_A", "user_B", "user_C"), key="prompt_principal")
    with settings:
        mode = st.radio("Redaction mode", tuple(RedactionMode), horizontal=True,
                        format_func=lambda value: value.value.capitalize(), key="prompt_mode")

    if st.button("Redact and simulate reply", key="redact_demo", type="primary", disabled=not prompt.strip()):
        response = service.redact(RedactionRequest(text=prompt, principal_id=owner, mode=mode))
        reply = f"Received the following request:\n\n{response.redacted_text}"
        restored = service.rehydrate(RehydrationRequest(text=reply, principal_id=owner)).text \
            if mode == RedactionMode.REVERSIBLE else None
        st.session_state.firewall_preview = ((prompt, owner, mode), response, reply, restored)
    preview = st.session_state.get("firewall_preview")
    if preview is None or preview[0] != (prompt, owner, mode):
        return

    _, response, reply, restored = preview
    original, outbound = st.columns(2)
    with original:
        st.markdown("**Detected spans**")
        st.html(_highlight(prompt, response.spans))
        st.caption(f"{len(response.spans)} spans · " + ", ".join(sorted({s.entity for s in response.spans}))
                   if response.spans else "No identifiers detected.")
    with outbound:
        st.markdown("**Redacted outbound prompt**")
        st.code(response.redacted_text, language=None, wrap_lines=True)
    model, local = st.columns(2)
    with model:
        st.markdown("**Simulated model reply**")
        st.code(reply, language=None, wrap_lines=True)
    with local:
        st.markdown("**Local rehydrated reply**")
        if restored is None:
            st.caption("Irreversible masks have no vault mapping.")
        else:
            st.code(restored, language=None, wrap_lines=True)


def _show_hits(result: SearchSummary) -> None:
    allowed, blocked, found = st.columns(3)
    allowed.metric("Eligible chunks", result.eligible_chunks)
    blocked.metric("Blocked by consent or purpose", result.blocked_chunks)
    found.metric("Retrieval hits", len(result.hits))
    for hit in result.hits:
        with st.container(border=True):
            st.text(f"{hit.principal_id}  /  {hit.document_id}")
            st.text(hit.redacted_text)
            st.caption(f"Vector rank {hit.vector_rank or '—'} · BM25 rank {hit.lexical_rank or '—'}")


def _retrieval(service: Firewall) -> None:
    st.subheader("Consent-aware retrieval")
    corpus, load = st.columns([3, 1], vertical_alignment="bottom")
    with corpus:
        slug = st.selectbox("Synthetic corpus", tuple(_PRESETS), index=2,
                            format_func=lambda key: _PRESETS[key].title, key="rag_corpus")
    preset = _PRESETS[slug]
    st.session_state.setdefault("rag_query_text", _EXAMPLE_QUERY[_HR])
    st.session_state.setdefault("rag_purpose", "employee_onboarding")
    with load:
        ingest = st.button("Ingest corpus", key="rag_ingest")
    if ingest:
        result = service.ingest(IngestRequest(documents=preset.documents))
        st.session_state.rag_query_text = _EXAMPLE_QUERY[slug]
        st.session_state.rag_purpose = preset.documents[0].consent.purpose
        st.session_state.pop("rag_results", None)
        st.session_state.pop("erasure_result", None)
        st.success(f"Ingested {result.chunks} chunks from {result.documents} documents.")

    query_col, purpose_col = st.columns([3, 2])
    with query_col:
        query = st.text_input("Query", value=None, key="rag_query_text", max_chars=100_000) or ""
    with purpose_col:
        purposes = ("employee_onboarding", "kyc_verification", "claims_processing", "marketing")
        purpose = st.selectbox("Query purpose", purposes, index=None, key="rag_purpose")
    request = SearchRequest(query=query, purpose=purpose) if query.strip() and purpose is not None else None
    search = st.button("Search eligible chunks", key="rag_search", type="primary", disabled=request is None)
    if search and request is not None:
        st.session_state.rag_results = (request, service.query(request))

    results = st.session_state.get("rag_results")
    if results and results[0] == request:
        _show_hits(results[1])

    st.divider()
    st.subheader("Right-to-erasure")
    owner_col, erase_col = st.columns([3, 2], vertical_alignment="bottom")
    with owner_col:
        owner = st.selectbox("Principal to erase", ("user_A", "user_B", "user_C"), key="erase_owner")
    with erase_col:
        erase = st.button("Execute DPDP Erasure", key="erase_principal", disabled=request is None)
    if erase and request is not None:
        before = service.query(request)
        certificate = service.erase(owner)
        after = service.query(request)
        st.session_state.rag_results = (request, after)
        st.session_state.erasure_result = (
            certificate,
            sum(hit.principal_id == owner for hit in before.hits),
            sum(hit.principal_id == owner for hit in after.hits),
        )
        st.session_state.pop("firewall_preview", None)
        st.rerun()

    if record := st.session_state.get("erasure_result"):
        certificate, before_count, after_count = record
        st.success(f"Erasure complete for {certificate.principal_id}. Chunks removed "
                   f"{certificate.chunks_removed} · vault mappings removed {certificate.vault_entries_removed}.")
        before_col, after_col = st.columns(2)
        before_col.metric("Principal hits before erasure", before_count)
        after_col.metric("Principal hits after erasure", after_count)
        if service.rag.verify_certificate(certificate):
            st.caption("Deletion certificate signature verified locally.")
        st.download_button(
            "Download JSON deletion certificate", certificate.model_dump_json(indent=2),
            file_name=f"deletion-{certificate.principal_id}.json", mime="application/json",
            on_click="ignore",
        )


def _chart_scores(report: BenchmarkReport) -> go.Figure:
    labels = [entity.value for entity in report.per_entity]
    fig = go.Figure()
    for field, color in (("precision", "#126458"), ("recall", "#4276A0"), ("f1", "#947429")):
        fig.add_bar(name=field.upper() if field == "f1" else field.capitalize(), y=labels,
                    x=[getattr(value, field) for value in report.per_entity.values()],
                    orientation="h", marker_color=color, hovertemplate="%{y}: %{x:.1%}<extra></extra>")
    fig.update_layout(barmode="group", height=395, margin=dict(l=4, r=12, t=10, b=4),
                      legend=dict(orientation="h", y=1.13), paper_bgcolor="rgba(0,0,0,0)")
    fig.update_xaxes(range=[0, 1.04], tickformat=".0%")
    fig.update_yaxes(autorange="reversed")
    return fig


def _benchmark() -> None:
    st.subheader("Detector benchmark")
    if st.button("Run benchmark", key="run_benchmark", type="primary"):
        st.session_state.detector_report = evaluate_detector()
    if not (report := st.session_state.get("detector_report")):
        st.caption("Evaluate labeled synthetic messages with Indian identifiers and near-miss examples.")
        return

    precision, recall, latency = st.columns(3)
    precision.metric("Structured precision", f"{report.structured.precision:.2%}")
    recall.metric("Structured recall", f"{report.structured.recall:.2%}")
    latency.metric("Detector latency", f"{report.latency_ms_per_document:.3f} ms/doc")
    st.caption(f"{report.documents} messages · {report.structured.true_positives} correct structured matches · "
               f"False positives {report.structured.false_positives} · Misses {report.structured.false_negatives}")
    scores, timing = st.columns([3, 2])
    with scores:
        st.markdown("**Scores by identifier**")
        st.plotly_chart(_chart_scores(report), config={"displayModeBar": False})
    with timing:
        st.markdown("**Mean detection time**")
        fig = go.Figure(go.Bar(x=["Per message"], y=[report.latency_ms_per_document],
                               marker_color="#126458", width=[.45]))
        fig.update_layout(height=395, yaxis_title="Milliseconds", margin=dict(l=4, r=12, t=10, b=4),
                          paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig, config={"displayModeBar": False})


def _simulate_tampering(service: Firewall) -> AuditVerification:
    with TemporaryDirectory(prefix="privacy-lens-audit-") as temp:
        database = Database(Path(temp) / "sandbox.sqlite")
        with service.database.transaction() as source, closing(sqlite3.connect(database.path)) as target:
            source.backup(target)
        ledger = AuditLog(database)
        if not ledger.recent(1):
            ledger.append("sandbox_example", None, {"synthetic": True})
        with database.transaction(write=True) as conn:
            row_id = conn.execute("SELECT max(id) FROM audit_logs").fetchone()[0]
            conn.execute("UPDATE audit_logs SET event_type = 'sandbox_modified' WHERE id = ?", (row_id,))
        return ledger.verify_audit_chain()


def _audit(service: Firewall) -> None:
    st.subheader("Tamper-evident audit ledger")
    checks = service.audit.verify_audit_chain()
    verify, simulate = st.columns(2)
    with verify:
        if st.button("Verify live audit chain", key="verify_audit"):
            if checks.valid:
                st.success(f"Verified {checks.checked_rows} audit rows.")
            else:
                st.error(f"Integrity check failed at row {checks.corrupted_row_id}.")
    with simulate:
        if st.button("Simulate DB Tampering", key="tamper_demo", disabled=not checks.valid):
            st.session_state.tamper_result = _simulate_tampering(service)
        if simulated := st.session_state.get("tamper_result"):
            st.warning(f"Sandbox mutation detected at row {simulated.corrupted_row_id}.")

    if checks.valid:
        entries = service.audit.recent()
        if entries:
            st.dataframe([{
                "Row": entry.id,
                "Event": entry.event_type,
                "Principal": entry.principal_id or "—",
                "Timestamp (UTC)": entry.timestamp_utc.strftime("%Y-%m-%d %H:%M:%S"),
                "Retain until (UTC)": entry.retention_until_utc.strftime("%Y-%m-%d %H:%M:%S"),
                "Entry hash": entry.entry_hash,
            } for entry in entries], hide_index=True)
        else:
            st.caption("Redact a prompt or run a retrieval operation to record a live event.")
    else:
        st.error("The live ledger failed verification.")


def main() -> None:
    st.set_page_config(page_title="Privacy Lens", layout="wide")
    st.html(_STYLES)
    st.title("Privacy Lens")
    st.caption("A local DPDP demo for Indian PII, consent-aware retrieval, and verifiable erasure.")
    service = _service()
    firewall, retrieval, benchmark, audit = st.tabs(
        ("PII Playground", "Retrieval & Erasure", "Detector Benchmark", "Audit Ledger")
    )
    with firewall:
        _playground(service)
    with retrieval:
        _retrieval(service)
    with benchmark:
        _benchmark()
    with audit:
        _audit(service)


if __name__ == "__main__":
    main()
