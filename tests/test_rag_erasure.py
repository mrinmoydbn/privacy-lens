from datetime import timedelta

from cryptography.fernet import Fernet
import pytest

from privacy_lens.presets import get_presets
from privacy_lens.rag_store import RagStore
from privacy_lens.retrieval import TfidfEmbedder
from privacy_lens.schemas import Consent, RAGDocument, SearchRequest, utc_now
from privacy_lens.storage import Database
from privacy_lens.vault import Vault


class RecordingEmbedder:
    def __init__(self):
        self.corpora = []

    def fit(self, documents):
        self.corpora.append(tuple(documents))
        return TfidfEmbedder().fit(documents)


@pytest.fixture
def store(tmp_path):
    vault = Vault(Database(tmp_path / "rag.sqlite"), Fernet.generate_key())
    return RagStore(vault, b"k" * 32, RecordingEmbedder())


def _query(store, text, purpose="employee_onboarding"):
    return store.query(SearchRequest(query=text, purpose=purpose))


def test_surgical_erasure_proves_both_rankers_vault_and_signed_certificate(store):
    hr = get_presets()[2]
    alice, bob, dev = hr.documents
    store.ingest(hr.documents)
    alice_token = store.vault.redact_prompt(alice.text, "user_A").redacted_text
    bob_token = store.vault.redact_prompt(bob.text, "user_B").redacted_text
    lexical = _query(store, "monsoon field safety induction").hits[0]
    vector_only = _query(store, "inductions").hits[0]
    assert (lexical.principal_id, vector_only.principal_id) == ("user_A", "user_A")
    assert lexical.lexical_rank == 1 and lexical.vector_rank == 1
    assert vector_only.lexical_rank is None and vector_only.vector_rank == 1
    before_peers = [_query(store, phrase).hits[0] for phrase in ("forklift warehouse", "museum catalogue")]
    assert [hit.principal_id for hit in before_peers] == ["user_B", "user_C"]
    with store.database.transaction() as conn:
        before_rows = [tuple(row) for row in conn.execute(
            "SELECT * FROM chunks WHERE principal_id != 'user_A' ORDER BY id"
        )]
    assert b"DEMPA1234Q" not in store.database.path.read_bytes()
    assert b"Nila Iyer" not in store.database.path.read_bytes()

    certificate = store.erase_principal("user_A")
    with store.database.transaction() as conn:
        rows = [tuple(row) for row in conn.execute("SELECT * FROM chunks ORDER BY id")]
        assert rows == before_rows
        assert conn.execute("SELECT count(*) FROM vault_keys WHERE principal_id = 'user_A'").fetchone()[0] == 0
    store._embedder.corpora.clear()
    assert all(hit.principal_id != "user_A" for hit in _query(store, alice.text).hits)
    assert all(hit.principal_id != "user_A" for hit in _query(store, "inductions").hits)
    assert all("monsoon" not in tokens for corpus in store._embedder.corpora for tokens in corpus)
    assert [_query(store, phrase).hits[0].chunk_id for phrase in (
        "forklift warehouse", "museum catalogue",
    )] == [hit.chunk_id for hit in before_peers]
    assert store.vault.rehydrate_response(alice_token, "user_A") == alice_token
    assert store.vault.rehydrate_response(bob_token, "user_B") == bob.text
    assert (certificate.chunks_removed, certificate.vault_entries_removed, certificate.post_erasure_hits) == (1, 2, 0)
    assert store.verify_certificate(certificate)
    assert not store.verify_certificate(certificate.model_copy(update={"chunks_removed": 0}))
    retry = store.erase_principal("user_A")
    assert retry.chunks_removed == retry.vault_entries_removed == retry.post_erasure_hits == 0
    assert store.verify_certificate(retry)
    assert _query(store, dev.text).hits[0].principal_id == "user_C"


def test_purpose_expiry_and_future_grants_filter_before_both_rankers(store):
    now = utc_now()
    kyc = get_presets()[0].documents[0]
    expired = RAGDocument(
        document_id="expired", principal_id="user_B", text="Expireword remittance reversal.",
        consent=Consent(purpose="kyc_verification", consent_granted_at=now - timedelta(days=5),
                        expires_at=now - timedelta(days=1)),
    )
    future = RAGDocument(
        document_id="future", principal_id="user_C", text="Futureword remittance reversal.",
        consent=Consent(purpose="kyc_verification", consent_granted_at=now + timedelta(days=1),
                        expires_at=now + timedelta(days=5)),
    )
    store.ingest((kyc, expired, future))
    marketing = _query(store, "remittance reversal", "marketing")
    assert marketing.hits == () and marketing.blocked_chunks == 3
    assert store._embedder.corpora == []
    result = _query(store, "remittance reversal", "kyc_verification")
    assert [hit.principal_id for hit in result.hits] == ["user_A"]
    assert (result.eligible_chunks, result.blocked_chunks) == (1, 2)
    corpus = store._embedder.corpora[-1]
    assert len(corpus) == 1
    assert "expireword" not in corpus[0] and "futureword" not in corpus[0]


def test_chunk_ingest_replaces_same_owner_only_and_redacts_before_chunking(store):
    hr = get_presets()[2]
    first, second, _ = hr.documents
    long = first.model_copy(update={"text": "Notice " * 88 + "\nCustomer: Nila Iyer\n" + "Orientation " * 95})
    shared_id = second.model_copy(update={"document_id": first.document_id})
    result = store.ingest((long, shared_id))
    assert result.chunks == 4
    assert b"Nila Iyer" not in store.database.path.read_bytes()
    assert store.ingest((first,)).chunks == 1
    with store.database.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM chunks").fetchone()[0] == 2
    assert _query(store, "forklift").hits[0].principal_id == "user_B"


def test_erasure_rolls_back_both_tables_if_probe_fails(store, monkeypatch):
    hr = get_presets()[2]
    store.ingest(hr.documents)
    outbound = store.vault.redact_prompt(hr.documents[0].text, "user_A").redacted_text

    def fail(*args):
        raise RuntimeError("probe failed")

    with monkeypatch.context() as patch:
        patch.setattr(store, "_rank", fail)
        with pytest.raises(RuntimeError, match="probe failed"):
            store.erase_principal("user_A")
    assert store.vault.rehydrate_response(outbound, "user_A") == hr.documents[0].text
    assert _query(store, "monsoon").hits[0].principal_id == "user_A"
