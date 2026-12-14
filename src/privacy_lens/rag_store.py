"""Consent-aware hybrid ranking and atomic, verifiable principal erasure."""

from dataclasses import dataclass
from datetime import UTC, datetime
import hmac
import json
import re
import sqlite3
from typing import Annotated

from pydantic import Field, TypeAdapter

from privacy_lens.retrieval import BM25, Embedder, TfidfEmbedder, ranks, words
from privacy_lens.schemas import (
    DeletionCertificate, Identifier, Model, RAGDocument, SearchRequest, SearchResult, utc_now,
)
from privacy_lens.vault import Vault, mask_text

_PRINCIPAL = TypeAdapter(Identifier)
_CHUNK_WORDS = 90
_CHUNK_STEP = 75


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def _chunks(text: str) -> list[str]:
    matches = list(re.finditer(r"\S+", text))
    chunks = []
    for first in range(0, len(matches), _CHUNK_STEP):
        last = min(first + _CHUNK_WORDS, len(matches)) - 1
        chunks.append(text[matches[first].start():matches[last].end()])
        if last == len(matches) - 1:
            break
    return chunks


class IngestRequest(Model):
    documents: Annotated[tuple[RAGDocument, ...], Field(min_length=1, max_length=100)]


class IngestResult(Model):
    documents: int
    chunks: int


class SearchSummary(Model):
    hits: tuple[SearchResult, ...]
    eligible_chunks: int
    blocked_chunks: int


@dataclass(frozen=True)
class _Chunk:
    id: int
    document_id: str
    principal_id: str
    redacted_text: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "_Chunk":
        return cls(row["id"], row["document_id"], row["principal_id"], row["redacted_text"])


class RagStore:
    def __init__(self, vault: Vault, signing_key: bytes, embedder: Embedder | None = None):
        if len(signing_key) < 32:
            raise ValueError("deletion certificate signing key must have at least 32 bytes")
        self.vault = vault
        self.database = vault.database
        self._signing_key = signing_key
        self._embedder = embedder if embedder is not None else TfidfEmbedder()
        with self.database.transaction(write=True) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS chunks (
                    id INTEGER PRIMARY KEY,
                    document_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    consent_granted_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    redacted_text TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS chunks_owner ON chunks(principal_id, document_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS chunks_purpose ON chunks(purpose, expires_at)")

    def ingest(self, documents: tuple[RAGDocument, ...]) -> IngestResult:
        request = IngestRequest(documents=documents)
        keys = {(doc.principal_id, doc.document_id) for doc in request.documents}
        if len(keys) != len(request.documents):
            raise ValueError("duplicate principal and document ID in one batch")
        prepared = [(doc, _chunks(mask_text(doc.text).redacted_text)) for doc in request.documents]
        if any(not chunks for _, chunks in prepared):
            raise ValueError("documents must contain non-whitespace text")

        with self.database.transaction(write=True) as conn:
            for doc, chunks in prepared:
                conn.execute(
                    "DELETE FROM chunks WHERE principal_id = ? AND document_id = ?",
                    (doc.principal_id, doc.document_id),
                )
                conn.executemany("""
                    INSERT INTO chunks
                        (document_id, principal_id, purpose, consent_granted_at, expires_at, redacted_text)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    (doc.document_id, doc.principal_id, doc.consent.purpose,
                     _timestamp(doc.consent.consent_granted_at), _timestamp(doc.consent.expires_at), chunk)
                    for chunk in chunks
                ))
        return IngestResult(documents=len(prepared), chunks=sum(len(chunks) for _, chunks in prepared))

    @staticmethod
    def _eligible(conn: sqlite3.Connection, purpose: str, now: datetime) -> tuple[_Chunk, ...]:
        timestamp = _timestamp(now)
        rows = conn.execute("""
            SELECT id, document_id, principal_id, redacted_text FROM chunks
            WHERE purpose = ? AND consent_granted_at <= ? AND expires_at > ?
            ORDER BY id
        """, (purpose, timestamp, timestamp))
        return tuple(_Chunk.from_row(row) for row in rows)

    def _rank(
        self, eligible: tuple[_Chunk, ...], query: tuple[str, ...], limit: int,
    ) -> tuple[SearchResult, ...]:
        if not eligible or not query:
            return ()
        documents = [words(chunk.redacted_text) for chunk in eligible]
        vector = ranks(self._embedder.fit(documents).similarities(query), minimum=.08)
        lexical = ranks(BM25(documents).scores(query), minimum=0.0)
        scores = {
            index: sum(1 / (60 + ranking[index]) for ranking in (vector, lexical) if index in ranking)
            for index in vector.keys() | lexical.keys()
        }
        ordered = sorted(scores, key=lambda index: (-scores[index], eligible[index].id))
        return tuple(
            SearchResult(
                chunk_id=eligible[index].id, document_id=eligible[index].document_id,
                principal_id=eligible[index].principal_id, redacted_text=eligible[index].redacted_text,
                score=scores[index], vector_rank=vector.get(index), lexical_rank=lexical.get(index),
            )
            for index in ordered[:limit]
        )

    def query(self, request: SearchRequest) -> SearchSummary:
        terms = words(mask_text(request.query).redacted_text)
        # Serialize the local snapshot with writers so earlier index views cannot be reused.
        with self.database.transaction(write=True) as conn:
            eligible = self._eligible(conn, request.purpose, utc_now())
            total = conn.execute("SELECT count(*) FROM chunks").fetchone()[0]
            hits = self._rank(eligible, terms, request.limit)
        return SearchSummary(hits=hits, eligible_chunks=len(eligible), blocked_chunks=total - len(eligible))

    def erase_principal(self, principal_id: str) -> DeletionCertificate:
        principal_id = _PRINCIPAL.validate_python(principal_id)
        with self.database.transaction(write=True) as conn:
            probes = conn.execute("""
                SELECT purpose, min(id) AS first_id FROM chunks
                WHERE principal_id = ? GROUP BY purpose ORDER BY purpose
            """, (principal_id,)).fetchall()
            queries = [
                (row["purpose"], words(conn.execute(
                    "SELECT redacted_text FROM chunks WHERE id = ?", (row["first_id"],)
                ).fetchone()[0]))
                for row in probes
            ]
            removed = conn.execute("DELETE FROM chunks WHERE principal_id = ?", (principal_id,)).rowcount
            vault_entries = self.vault.purge_in_transaction(conn, principal_id)
            now = utc_now()
            remaining_chunks = conn.execute(
                "SELECT count(*) FROM chunks WHERE principal_id = ?", (principal_id,)
            ).fetchone()[0]
            remaining_vault = conn.execute(
                "SELECT count(*) FROM vault_keys WHERE principal_id = ?", (principal_id,)
            ).fetchone()[0]
            hits = 0
            for purpose, terms in queries:
                eligible = self._eligible(conn, purpose, now)
                hits += sum(hit.principal_id == principal_id for hit in self._rank(eligible, terms, 100))
            if remaining_chunks or remaining_vault or hits:
                raise RuntimeError("post-erasure verification failed")
            fields = {
                "principal_id": principal_id, "chunks_removed": removed,
                "vault_entries_removed": vault_entries, "post_erasure_hits": hits,
                "timestamp_utc": _timestamp(now),
            }
            certificate = DeletionCertificate(**fields, signature=self._signature(fields))
        return certificate

    def _signature(self, fields: dict) -> str:
        payload = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.digest(self._signing_key, b"privacy-lens:erasure:v1\0" + payload, "sha256").hex()

    def verify_certificate(self, certificate: DeletionCertificate) -> bool:
        fields = certificate.model_dump(exclude={"signature"})
        fields["timestamp_utc"] = _timestamp(certificate.timestamp_utc)
        return hmac.compare_digest(certificate.signature, self._signature(fields))
