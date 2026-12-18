"""Refresh status and a non-destructive SQLite restore rehearsal."""
import json
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from common import ROOT

STATUS = ROOT / "data/local/refresh_status.json"


def write_status(state, **fields):
    old = json.loads(STATUS.read_text(encoding="utf-8")) if STATUS.exists() else {}
    now = datetime.now(timezone.utc).isoformat()
    old.update(state=state, updated_at=now, **fields)
    if state == "success":
        old.update(last_success=now, error=None, detail=None)
    STATUS.parent.mkdir(parents=True, exist_ok=True)
    temp = STATUS.with_suffix(".tmp")
    temp.write_text(json.dumps(old, indent=2), encoding="utf-8")
    temp.replace(STATUS)


def refresh_health(live, now=None, status_path=STATUS):
    now = now or datetime.now(timezone.utc)
    status = json.loads(status_path.read_text(encoding="utf-8")) if status_path.exists() else {}
    stamp = (live or {}).get("refreshed_at")
    age = (now - datetime.fromisoformat(stamp)).total_seconds() / 3600 if stamp else None
    warnings = []
    if age is None or age > 48:
        warnings.append("Operational CVE catalogue is stale or has no refresh timestamp.")
    if status.get("state") == "failed":
        warnings.append("The latest refresh failed; the previous catalogue remains active.")
    return {"state": status.get("state", "unknown"), "last_success": status.get("last_success"),
            "catalogue_age_hours": round(age, 1) if age is not None else None, "warnings": warnings,
            "stale": age is None or age > 48}


def restore_rehearsal(source, directory):
    """Back up live DB, restore to an isolated file, validate integrity and exact table contents."""
    from inventory_store import InventoryStore
    backup = InventoryStore(source).backup(directory)
    with tempfile.TemporaryDirectory(prefix="triage-restore-") as tmp:
        restored = Path(tmp) / "restored.sqlite3"
        with closing(sqlite3.connect(backup)) as src, closing(sqlite3.connect(restored)) as dst:
            src.backup(dst)
            if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise RuntimeError("Restored database failed integrity check")
            if dst.execute("PRAGMA foreign_key_check").fetchall():
                raise RuntimeError("Restored database has broken references")
            tables = [r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            counts = {}
            for table in tables:
                quoted = '"' + table.replace('"', '""') + '"'
                original = src.execute("SELECT * FROM " + quoted).fetchall()
                actual = dst.execute("SELECT * FROM " + quoted).fetchall()
                if sorted(map(repr, original)) != sorted(map(repr, actual)):
                    raise RuntimeError("Restored table differs: " + table)
                counts[table] = len(actual)
        InventoryStore(restored).check()
    return {"backup": str(backup), "integrity": "ok", "foreign_keys": "ok", "rows": counts,
            "production_database_overwritten": False}
