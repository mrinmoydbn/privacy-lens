"""Connection and transaction settings shared by the local SQLite stores."""

from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
from threading import local


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._active = local()

    @contextmanager
    def transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        active = getattr(self._active, "connection", None)
        if active is not None:
            if write and not self._active.write:
                raise RuntimeError("cannot start a write inside a read transaction")
            active.execute("SAVEPOINT nested_operation")
            try:
                yield active
            except BaseException:
                active.execute("ROLLBACK TO nested_operation")
                raise
            finally:
                active.execute("RELEASE nested_operation")
            return

        with closing(sqlite3.connect(self.path, timeout=10, isolation_level=None)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA secure_delete = ON")
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            self._active.connection = conn
            self._active.write = write
            try:
                yield conn
            except BaseException:
                conn.rollback()
                raise
            else:
                conn.commit()
            finally:
                self._active.connection = None
