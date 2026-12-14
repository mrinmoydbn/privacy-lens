"""Principal-scoped reversible tokens and irreversible prompt masking."""

from base64 import urlsafe_b64decode
from collections.abc import Callable
import hmac
import re
import sqlite3

from cryptography.fernet import Fernet

from privacy_lens.detector import detect_pii
from privacy_lens.schemas import Entity, PIISpan, RedactionMode, RedactionRequest, RedactionResponse
from privacy_lens.storage import Database

_TOKEN = re.compile(r"<(?:LITERAL_LT|(?:"
                    + "|".join(entity.value for entity in Entity) + r")_[a-f0-9]{32})>")
_LITERAL_LT = "<LITERAL_LT>"


def _mask(span: PIISpan, raw: str) -> str:
    if span.entity == Entity.AADHAAR:
        return f"XXXX-XXXX-{raw[-4:]}"
    return f"[{span.entity}_REDACTED]"


def _replace_spans(
    text: str, spans: tuple[PIISpan, ...], replace: Callable[[PIISpan, str], str],
    *, escape_literals: bool = False,
) -> str:
    output: list[str] = []
    cursor = 0
    for span in spans:
        segment = text[cursor:span.start]
        output.append(segment.replace("<", _LITERAL_LT) if escape_literals else segment)
        output.append(replace(span, text[span.start:span.end]))
        cursor = span.end
    tail = text[cursor:]
    output.append(tail.replace("<", _LITERAL_LT) if escape_literals else tail)
    return "".join(output)


def mask_text(text: str) -> RedactionResponse:
    spans = detect_pii(text)
    return RedactionResponse(redacted_text=_replace_spans(text, spans, _mask), spans=spans)


class Vault:
    def __init__(self, database: Database, master_key: bytes):
        self.database = database
        self._master = Fernet(master_key)
        with self.database.transaction(write=True) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_keys (
                    principal_id TEXT PRIMARY KEY,
                    wrapped_key BLOB NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_entries (
                    principal_id TEXT NOT NULL REFERENCES vault_keys(principal_id) ON DELETE CASCADE,
                    token TEXT NOT NULL,
                    ciphertext BLOB NOT NULL,
                    PRIMARY KEY (principal_id, token)
                )
            """)

    def _get_key(self, conn: sqlite3.Connection, principal_id: str) -> bytes | None:
        row = conn.execute(
            "SELECT wrapped_key FROM vault_keys WHERE principal_id = ?", (principal_id,)
        ).fetchone()
        return self._master.decrypt(row["wrapped_key"]) if row else None

    def redact_prompt(
        self, text: str, principal_id: str, mode: RedactionMode = RedactionMode.REVERSIBLE,
    ) -> RedactionResponse:
        request = RedactionRequest(text=text, principal_id=principal_id, mode=mode)
        if request.mode == RedactionMode.IRREVERSIBLE:
            return mask_text(text)

        spans = detect_pii(text)
        if not spans:
            return RedactionResponse(redacted_text=text.replace("<", _LITERAL_LT), spans=())

        with self.database.transaction(write=True) as conn:
            key = self._get_key(conn, principal_id)
            if key is None:
                key = Fernet.generate_key()
                conn.execute(
                    "INSERT INTO vault_keys VALUES (?, ?)", (principal_id, self._master.encrypt(key))
                )
            cipher = Fernet(key)
            digest_key = hmac.digest(urlsafe_b64decode(key), b"privacy-lens:tokens:v1", "sha256")

            def tokenize(span: PIISpan, raw: str) -> str:
                raw_bytes = raw.encode("utf-8")
                message = span.entity.value.encode("ascii") + b"\0" + raw_bytes
                digest = hmac.digest(digest_key, message, "sha256").hex()[:32]
                token = f"<{span.entity}_{digest}>"
                conn.execute(
                    "INSERT INTO vault_entries VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                    (principal_id, token, cipher.encrypt(raw_bytes)),
                )
                return token

            outbound = _replace_spans(text, spans, tokenize, escape_literals=True)
        return RedactionResponse(redacted_text=outbound, spans=spans)

    def rehydrate_response(self, text: str, principal_id: str) -> str:
        if _TOKEN.search(text) is None:
            return text
        with self.database.transaction() as conn:
            key = self._get_key(conn, principal_id)
            cipher = Fernet(key) if key is not None else None

            def restore(match: re.Match[str]) -> str:
                token = match.group()
                if token == _LITERAL_LT:
                    return "<"
                if cipher is None:
                    return token
                row = conn.execute(
                    "SELECT ciphertext FROM vault_entries WHERE principal_id = ? AND token = ?",
                    (principal_id, token),
                ).fetchone()
                return cipher.decrypt(row["ciphertext"]).decode("utf-8") if row else token

            return _TOKEN.sub(restore, text)

    @staticmethod
    def purge_in_transaction(conn: sqlite3.Connection, principal_id: str) -> int:
        count = conn.execute(
            "DELETE FROM vault_entries WHERE principal_id = ?", (principal_id,)
        ).rowcount
        conn.execute("DELETE FROM vault_keys WHERE principal_id = ?", (principal_id,))
        return count

    def purge_principal(self, principal_id: str) -> int:
        with self.database.transaction(write=True) as conn:
            return self.purge_in_transaction(conn, principal_id)
