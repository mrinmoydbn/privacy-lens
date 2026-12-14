"""Local service shared by API and console, with atomic ledger events."""

from base64 import urlsafe_b64encode
from hashlib import sha256
import hmac
import os
from pathlib import Path
import sqlite3
import tempfile

from privacy_lens.audit import AuditLog
from privacy_lens.rag_store import IngestRequest, IngestResult, RagStore, SearchSummary
from privacy_lens.schemas import (
    DeletionCertificate, RedactionRequest, RedactionResponse, RehydrationRequest,
    RehydrationResponse, SearchRequest,
)
from privacy_lens.storage import Database
from privacy_lens.vault import Vault


def _local_seed(conn: sqlite3.Connection, path: Path) -> bytes:
    conn.execute("CREATE TABLE IF NOT EXISTS installation_key (fingerprint TEXT NOT NULL)")
    row = conn.execute("SELECT fingerprint FROM installation_key").fetchone()
    if not path.exists():
        if row:
            raise RuntimeError("local key file is missing")
        fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".key-")
        scratch = Path(temporary)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(os.urandom(32))
                stream.flush()
                os.fsync(stream.fileno())
            scratch.replace(path)
        finally:
            scratch.unlink(missing_ok=True)

    seed = path.read_bytes()
    fingerprint = sha256(seed).hexdigest()
    if len(seed) != 32 or (row and row["fingerprint"] != fingerprint):
        raise RuntimeError("local key file does not match this installation")
    if row is None:
        conn.execute("INSERT INTO installation_key VALUES (?)", (fingerprint,))
    return seed


class Firewall:
    def __init__(self, directory: str | Path):
        self.database = Database(Path(directory) / "firewall.sqlite")
        with self.database.transaction(write=True) as conn:
            seed = _local_seed(conn, self.database.path.with_name("local.key"))
            vault_key = hmac.digest(seed, b"privacy-lens:vault:v1", "sha256")
            signing_key = hmac.digest(seed, b"privacy-lens:certificate:v1", "sha256")
            self.vault = Vault(self.database, urlsafe_b64encode(vault_key))
            self.rag = RagStore(self.vault, signing_key)
            self.audit = AuditLog(self.database)

    def redact(self, request: RedactionRequest) -> RedactionResponse:
        with self.database.transaction(write=True):
            response = self.vault.redact_prompt(request.text, request.principal_id, request.mode)
            self.audit.append("redact", request.principal_id, {
                "mode": request.mode.value, "span_count": len(response.spans),
            })
        return response

    def rehydrate(self, request: RehydrationRequest) -> RehydrationResponse:
        with self.database.transaction(write=True):
            text = self.vault.rehydrate_response(request.text, request.principal_id)
            self.audit.append("rehydrate", request.principal_id, {"changed": text != request.text})
        return RehydrationResponse(text=text)

    def ingest(self, request: IngestRequest) -> IngestResult:
        with self.database.transaction(write=True):
            result = self.rag.ingest(request.documents)
            self.audit.append("rag_ingest", None, result.model_dump())
        return result

    def query(self, request: SearchRequest) -> SearchSummary:
        with self.database.transaction(write=True):
            result = self.rag.query(request)
            self.audit.append("rag_query", None, {"hits": len(result.hits), "blocked": result.blocked_chunks})
        return result

    def erase(self, principal_id: str) -> DeletionCertificate:
        with self.database.transaction(write=True):
            certificate = self.rag.erase_principal(principal_id)
            self.audit.append("principal_erase", principal_id, {
                "chunks_removed": certificate.chunks_removed,
                "vault_entries_removed": certificate.vault_entries_removed,
                "post_erasure_hits": certificate.post_erasure_hits,
            })
        return certificate
