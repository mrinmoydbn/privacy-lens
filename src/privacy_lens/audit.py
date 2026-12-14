"""Canonical SHA-256 audit chain with a recorded tip for truncation checks."""

from datetime import timedelta
from hashlib import sha256
import json
import sqlite3

from pydantic import AwareDatetime

from privacy_lens.schemas import AuditVerification, Identifier, Model, utc_now
from privacy_lens.storage import Database

_GENESIS = "0" * 64
_FIELDS = ("id", "event_type", "principal_id", "metadata_json", "timestamp_utc", "retention_until_utc")
Metadata = dict[str, str | int | bool]


class AuditEntry(Model):
    id: int
    prev_hash: str
    event_type: Identifier
    principal_id: Identifier | None
    metadata: Metadata
    timestamp_utc: AwareDatetime
    retention_until_utc: AwareDatetime
    entry_hash: str


class AuditIntegrityError(RuntimeError):
    pass


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _hash(previous: str, payload: dict[str, object]) -> str:
    return sha256(previous.encode("ascii") + _canonical(payload).encode("ascii")).hexdigest()


class AuditLog:
    def __init__(self, database: Database):
        self.database = database
        with database.transaction(write=True) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY,
                    prev_hash TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    principal_id TEXT,
                    metadata_json TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    retention_until_utc TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_tip (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    row_id INTEGER NOT NULL,
                    entry_hash TEXT NOT NULL
                )
            """)
            conn.execute("INSERT OR IGNORE INTO audit_tip VALUES (1, 0, ?)", (_GENESIS,))

    def append(self, event_type: str, principal_id: str | None, metadata: Metadata) -> AuditEntry:
        with self.database.transaction(write=True) as conn:
            status = self._verify(conn)
            if not status.valid:
                raise AuditIntegrityError("audit chain verification failed")
            tip = conn.execute("SELECT entry_hash FROM audit_tip WHERE singleton = 1").fetchone()[0]
            now = utc_now()
            payload = {
                "id": status.checked_rows + 1,
                "event_type": event_type,
                "principal_id": principal_id,
                "metadata_json": _canonical(metadata),
                "timestamp_utc": now.isoformat(timespec="microseconds"),
                "retention_until_utc": (now + timedelta(days=365)).isoformat(timespec="microseconds"),
            }
            digest = _hash(tip, payload)
            entry = self._entry({**payload, "prev_hash": tip, "entry_hash": digest})
            conn.execute("""
                INSERT INTO audit_logs
                    (id, event_type, principal_id, metadata_json, timestamp_utc,
                     retention_until_utc, prev_hash, entry_hash)
                VALUES (:id, :event_type, :principal_id, :metadata_json, :timestamp_utc,
                        :retention_until_utc, :prev_hash, :entry_hash)
            """, {**payload, "prev_hash": tip, "entry_hash": digest})
            conn.execute("UPDATE audit_tip SET row_id = ?, entry_hash = ? WHERE singleton = 1",
                         (entry.id, digest))
        return entry

    @staticmethod
    def _entry(row: sqlite3.Row | dict) -> AuditEntry:
        fields = dict(row)
        fields["metadata"] = json.loads(fields.pop("metadata_json"))
        return AuditEntry.model_validate(fields)

    def recent(self, limit: int = 50) -> tuple[AuditEntry, ...]:
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        with self.database.transaction() as conn:
            if not self._verify(conn).valid:
                raise AuditIntegrityError("audit chain verification failed")
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
            return tuple(self._entry(row) for row in rows)

    @staticmethod
    def _verify(conn: sqlite3.Connection) -> AuditVerification:
        previous = _GENESIS
        checked = 0
        for row in conn.execute("SELECT * FROM audit_logs ORDER BY id"):
            expected_id = checked + 1
            if row["id"] != expected_id:
                return AuditVerification(valid=False, checked_rows=checked, corrupted_row_id=expected_id)
            try:
                digest = _hash(previous, {field: row[field] for field in _FIELDS})
            except (TypeError, ValueError):
                return AuditVerification(valid=False, checked_rows=checked, corrupted_row_id=row["id"])
            if row["prev_hash"] != previous or row["entry_hash"] != digest:
                return AuditVerification(valid=False, checked_rows=checked, corrupted_row_id=row["id"])
            previous = digest
            checked += 1

        tip = conn.execute("SELECT row_id, entry_hash FROM audit_tip WHERE singleton = 1").fetchone()
        if tip is None or (tip["row_id"], tip["entry_hash"]) != (checked, previous):
            row_id = checked + 1 if tip and tip["row_id"] > checked else checked or None
            return AuditVerification(valid=False, checked_rows=checked, corrupted_row_id=row_id)
        return AuditVerification(valid=True, checked_rows=checked)

    def verify_audit_chain(self) -> AuditVerification:
        with self.database.transaction() as conn:
            return self._verify(conn)
