from datetime import timedelta

from fastapi.testclient import TestClient
import pytest

from privacy_lens.api import create_app
from privacy_lens.audit import AuditLog
from privacy_lens.firewall import Firewall
from privacy_lens.schemas import DeletionCertificate
from privacy_lens.storage import Database


def test_audit_locates_a_direct_sql_mutation_and_detects_truncation(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    audit = AuditLog(db)
    assert audit.verify_audit_chain().valid
    first = audit.append("redact", "user_A", {"span_count": 2})
    second = audit.append("rag_query", None, {"hits": 1})
    third = audit.append("principal_erase", "user_A", {"chunks_removed": 3})
    assert first.retention_until_utc - first.timestamp_utc == timedelta(days=365)
    assert second.prev_hash == first.entry_hash and third.prev_hash == second.entry_hash
    assert audit.verify_audit_chain().model_dump() == {
        "valid": True, "checked_rows": 3, "corrupted_row_id": None,
    }
    with db.transaction(write=True) as conn:
        conn.execute("UPDATE audit_logs SET principal_id = 'user_B' WHERE id = ?", (second.id,))
    assert audit.verify_audit_chain().model_dump() == {
        "valid": False, "checked_rows": 1, "corrupted_row_id": second.id,
    }
    with db.transaction(write=True) as conn:
        conn.execute("UPDATE audit_logs SET principal_id = NULL WHERE id = ?", (second.id,))
        conn.execute("DELETE FROM audit_logs WHERE id = ?", (third.id,))
    assert audit.verify_audit_chain().corrupted_row_id == third.id


def test_fastapi_end_to_end_and_persistent_keys(tmp_path):
    app = create_app(tmp_path)
    with TestClient(app, base_url="http://localhost") as client:
        health = client.get("/health")
        assert health.json() == {"status": "ok"}
        assert health.headers["Cache-Control"] == "no-store"
        assert client.get("/health", headers={"Host": "demo.invalid"}).status_code == 400
        presets = client.get("/presets").json()
        documents = presets[2]["documents"]
        text = documents[0]["text"]
        original = {"text": text, "principal_id": "user_A"}
        redacted = client.post("/redact", json=original)
        assert redacted.status_code == 200
        tokenized = redacted.json()["redacted_text"]
        assert "DEMPA1234Q" not in tokenized
        assert client.post("/rehydrate", json={**original, "text": tokenized}).json()["text"] == text
        bad = client.post("/redact", json={**original, "mode": text})
        assert bad.status_code == 422 and "DEMPA1234Q" not in bad.text
        assert client.post("/rag/ingest", json={"documents": documents[:1] * 2}).status_code == 422
        assert client.post("/rag/ingest", json={"documents": documents}).status_code == 201
        intent = {"query": "monsoon induction", "purpose": "employee_onboarding"}
        assert client.post("/rag/query", json=intent).json()["hits"][0]["principal_id"] == "user_A"
        assert client.post("/rag/query", json={**intent, "purpose": "marketing"}).json()["hits"] == []
        assert client.get("/benchmark").json()["structured"]["recall"] >= .95
        assert client.delete("/principals/bad%20id/erase").status_code == 422
        response = client.delete("/principals/user_A/erase")
        assert response.status_code == 200
        certificate = DeletionCertificate.model_validate(response.json())
        assert certificate.post_erasure_hits == 0
        assert client.post("/rag/query", json=intent).json()["hits"] == []
        assert client.get("/audit/verify").json()["valid"] is True
        audit_logs = client.get("/audit/logs")
        assert "DEMPA1234Q" not in audit_logs.text and "monsoon induction" not in audit_logs.text
        assert "principal_erase" in {row["event_type"] for row in audit_logs.json()}

    restarted = Firewall(tmp_path)
    assert restarted.rag.verify_certificate(certificate)
    assert restarted.vault.rehydrate_response(tokenized, "user_A") == tokenized
    (tmp_path / "local.key").unlink()
    with pytest.raises(RuntimeError, match="key file is missing"):
        Firewall(tmp_path)


def test_api_rolls_back_if_the_ledger_is_tampered(tmp_path):
    app = create_app(tmp_path)
    with TestClient(app, base_url="http://localhost") as client:
        docs = client.get("/presets").json()[2]["documents"]
        assert client.post("/rag/ingest", json={"documents": docs}).status_code == 201
        with app.state.firewall.database.transaction(write=True) as conn:
            conn.execute("UPDATE audit_logs SET event_type = 'rewritten' WHERE id = 1")
        assert client.delete("/principals/user_A/erase").status_code == 503
        assert client.get("/audit/verify").json()["corrupted_row_id"] == 1
        with app.state.firewall.database.transaction() as conn:
            assert conn.execute("SELECT count(*) FROM chunks WHERE principal_id = 'user_A'").fetchone()[0] == 1
