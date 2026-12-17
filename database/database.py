"""Database engine, sessions and schema initialisation."""
from __future__ import annotations

import json
import os
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from database.models import SCHEMA_VERSION, Base, SystemSetting

# Settings created on first start. SAFE MODE IS ON by default: automated enforcement must
# be switched on deliberately by an administrator.
DEFAULT_SETTINGS = {
    "schema_version": SCHEMA_VERSION,
    "safe_mode": True,
    "poll_interval_seconds": 1,
    "alert_cooldown_seconds": 30,
    "traffic_retention_hours": 24,
    "detection_mode": "fixed_threshold",  # or "adaptive_baseline" (research extension)
}


class Database:
    def __init__(self, url: str):
        self.url = url
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        self.engine: Engine = create_engine(url, connect_args=connect_args, future=True)
        if url.startswith("sqlite"):
            event.listen(self.engine, "connect", _sqlite_pragmas)
        self.SessionLocal = sessionmaker(self.engine, expire_on_commit=False, future=True)

    def init_schema(self) -> None:
        Base.metadata.create_all(self.engine)
        self._restrict_file_mode()
        with self.session() as s:
            existing = {row.key for row in s.scalars(select(SystemSetting))}
            for key, value in DEFAULT_SETTINGS.items():
                if key not in existing:
                    s.add(SystemSetting(key=key, value=json.dumps(value)))
            stored = s.get(SystemSetting, "schema_version")
            if stored and json.loads(stored.value) != SCHEMA_VERSION:
                raise RuntimeError(f"database schema version {stored.value} != code version {SCHEMA_VERSION}")

    def _restrict_file_mode(self) -> None:
        """The database holds password hashes and the audit trail: owner-only (0600), on POSIX."""
        path = self.engine.url.database if self.url.startswith("sqlite") else None
        if not path or path == ":memory:" or os.name != "posix":
            return
        for p in (path, path + "-wal", path + "-shm"):
            try:
                os.chmod(p, 0o600)
            except FileNotFoundError:
                pass
            except PermissionError:  # owned by another user: leave it, never fail startup on this
                pass

    @contextmanager
    def session(self) -> Iterator[Session]:
        s = self.SessionLocal()
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()


def _sqlite_pragmas(dbapi_conn, _record) -> None:
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA busy_timeout=5000")
    cur.close()


def sqlite_url(path: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    return "sqlite:///" + os.path.abspath(path).replace("\\", "/")
