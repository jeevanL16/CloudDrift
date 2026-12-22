"""Transactional SQLite storage for versioned records and scoped history."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from time import time
from typing import TypeVar

from .model import DriftError, Mode, Record, canonical, now, uid

T = TypeVar("T", bound=Record)


class Store:
    def __init__(self, root: Path, mode: Mode):
        if mode not in {"live", "fixture"}:
            raise DriftError("Storage mode must be live or fixture")
        self.mode = mode
        self.root = root.resolve() / mode
        if self.root.resolve() != self.root:
            raise DriftError("The mode-specific store must not redirect through a link")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.root / "history.sqlite3"
        if self.path.resolve() != self.path:
            raise DriftError("The history database must not redirect through a link")
        with self.transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            db.execute(
                "INSERT OR IGNORE INTO metadata VALUES ('mode', ?), ('schema', '1')", (mode,)
            )
            metadata = dict(db.execute("SELECT key, value FROM metadata"))
            if metadata != {"mode": mode, "schema": "1"}:
                raise DriftError("Database mode or schema is incompatible")
            db.execute("""
                CREATE TABLE IF NOT EXISTS records (
                    kind TEXT NOT NULL, id TEXT NOT NULL, scope TEXT NOT NULL,
                    stamp TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (kind, id)
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS record_scope ON records(kind, scope, stamp)")
            db.execute("""
                CREATE TABLE IF NOT EXISTS requests (
                    lane TEXT PRIMARY KEY, next_at REAL NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS executing (
                    target TEXT PRIMARY KEY, plan_id TEXT NOT NULL
                )
            """)

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=20)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @contextmanager
    def reader(self, db=None):
        if db is not None:
            yield db
            return
        conn = sqlite3.connect(self.path, timeout=20)
        try:
            yield conn
        finally:
            conn.close()

    def put(self, db, kind, ident, payload, scope=""):
        raw = payload.model_dump(mode="json") if isinstance(payload, Record) else payload
        db.execute(
            """
            INSERT INTO records VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (kind, id) DO UPDATE
            SET scope=excluded.scope, stamp=excluded.stamp, payload=excluded.payload
        """,
            (kind, ident, scope, now().isoformat(), canonical(raw)),
        )

    def get(self, kind: str, ident: str, model: type[T], db=None) -> T:
        with self.reader(db) as conn:
            row = conn.execute(
                "SELECT payload FROM records WHERE kind=? AND id=?", (kind, ident)
            ).fetchone()
        if row is None:
            raise DriftError(f"No {kind} found for that ID")
        return model.model_validate_json(row[0])

    def list(self, kind: str, model: type[T], *, scope=None, db=None) -> list[T]:
        return [model.model_validate_json(row) for row in self.raw(kind, scope=scope, db=db)]

    def raw(self, kind, *, scope=None, db=None):
        with self.reader(db) as conn:
            if scope is None:
                rows = conn.execute(
                    "SELECT payload FROM records WHERE kind=? ORDER BY stamp DESC, id", (kind,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload FROM records WHERE kind=? AND scope=? ORDER BY stamp DESC, id",
                    (kind, scope),
                ).fetchall()
        return [row[0] for row in rows]

    def audit(self, db, action, target, **details):
        ident = uid()
        self.put(
            db,
            "audit",
            ident,
            {
                "schema_version": 1,
                "id": ident,
                "time": now().isoformat(),
                "action": action,
                "target": target,
                "details": details,
                "mode": self.mode,
            },
            target,
        )

    def check_slot(self, lane, interval):
        with self.transaction() as db:
            current = time()
            row = db.execute("SELECT next_at FROM requests WHERE lane=?", (lane,)).fetchone()
            if row and row[0] > current:
                return row[0] - current
            db.execute("INSERT OR REPLACE INTO requests VALUES (?, ?)", (lane, current + interval))
        return 0
