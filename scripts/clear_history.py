#!/usr/bin/env python3
"""Back up the database, then delete old incidents and their blocks, for a clean demo.

    .venv/bin/python scripts/clear_history.py

Accounts, policies, settings, traffic figures and the audit log are kept. Refuses while a block
is active or an incident is open. Restore: stop CYBERNEX and copy the backup over instance/sentry.db
(and delete instance/sentry.db-wal and -shm).
"""
import os
import sqlite3
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from backend.config import load_config  # noqa: E402
from backend.services import audit  # noqa: E402
from database.database import Database, sqlite_url  # noqa: E402
from database.models import FlowRule, MitigationAction, SecurityIncident  # noqa: E402

TABLES = (FlowRule, MitigationAction, SecurityIncident)  # children first


class CliActor:
    id = None
    username = "cli"


def backup(path: str) -> str:
    folder = os.path.join(os.path.dirname(path), "backups")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    target = os.path.join(folder, time.strftime("sentry_%Y%m%d_%H%M%S.db"))
    os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    src, dst = sqlite3.connect(path), sqlite3.connect(target)
    try:
        src.backup(dst)
        if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise SystemExit("The backup is damaged. Nothing was deleted.")
        for model in TABLES:
            count = f"SELECT count(*) FROM {model.__tablename__}"
            if src.execute(count).fetchone() != dst.execute(count).fetchone():
                raise SystemExit("The backup is incomplete. Nothing was deleted.")
    finally:
        src.close()
        dst.close()
    return target


def main() -> int:
    path = load_config()["SENTRY_DB_PATH"]
    db = Database(sqlite_url(path))
    with db.session() as s:
        active = s.query(MitigationAction).filter(MitigationAction.status.in_(("pending", "installed"))).count()
        still_open = s.query(SecurityIncident).filter(SecurityIncident.closed_at.is_(None)).count()
    if active or still_open:
        print(f"Not cleared: {active} active block(s), {still_open} open incident(s). Unblock first, then wait 10 seconds.")
        return 1
    saved = backup(path)
    with db.session() as s:
        gone = {m.__tablename__: s.query(m).delete() for m in TABLES}
        audit.record(s, "system", "history_cleared", actor=CliActor(), details={**gone, "backup": os.path.basename(saved)})
    print(f"Backup: {saved}\nDeleted: " + ", ".join(f"{n} {k}" for k, n in gone.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
