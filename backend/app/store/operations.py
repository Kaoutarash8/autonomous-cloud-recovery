"""Persistance des opérations dans SQLite (un fichier, sans serveur).

Une connexion est ouverte par appel : sûr entre threads, suffisant pour le
volume attendu. Pour plusieurs instances de la plateforme, remplacer ce module
par PostgreSQL sans toucher aux appelants.
"""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Optional

from app.models.operations import Operation, OperationDetail, OperationEvent, Stage

_SCHEMA = """
CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    error TEXT,
    source TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS operation_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    message TEXT NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_operation ON operation_events(operation_id);
CREATE TABLE IF NOT EXISTS analysis_reports (
    operation_id TEXT PRIMARY KEY REFERENCES operations(id) ON DELETE CASCADE,
    verdict TEXT NOT NULL,
    analyzer_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    report TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class OperationStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @staticmethod
    def _to_operation(row: sqlite3.Row) -> Operation:
        return Operation(
            id=row["id"], name=row["name"], source_type=row["source_type"],
            status=Stage(row["status"]), created_at=row["created_at"],
            updated_at=row["updated_at"], error=row["error"],
            source=json.loads(row["source"]),
        )

    def create(self, op_id: str, name: str, source_type: str, source: dict,
               message: str) -> Operation:
        now = _now()
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO operations (id, name, source_type, status, created_at,"
                " updated_at, error, source) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                (op_id, name, source_type, Stage.RECEIVED.value, now, now,
                 json.dumps(source)),
            )
            conn.execute(
                "INSERT INTO operation_events (operation_id, stage, message, timestamp)"
                " VALUES (?, ?, ?, ?)",
                (op_id, Stage.RECEIVED.value, message, now),
            )
        return self.get(op_id)

    def get(self, op_id: str) -> Optional[OperationDetail]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM operations WHERE id = ?", (op_id,)
            ).fetchone()
            if row is None:
                return None
            events = conn.execute(
                "SELECT stage, message, timestamp FROM operation_events"
                " WHERE operation_id = ? ORDER BY seq", (op_id,)
            ).fetchall()
        return OperationDetail(
            **self._to_operation(row).model_dump(),
            events=[OperationEvent(**dict(e)) for e in events],
        )

    def list(self, limit: int = 50) -> list[Operation]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM operations ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._to_operation(r) for r in rows]

    def transition(self, op_id: str, stage: Stage, message: str,
                   error: Optional[str] = None) -> None:
        now = _now()
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE operations SET status = ?, updated_at = ?, error = ? WHERE id = ?",
                (stage.value, now, error, op_id),
            )
            conn.execute(
                "INSERT INTO operation_events (operation_id, stage, message, timestamp)"
                " VALUES (?, ?, ?, ?)",
                (op_id, stage.value, message, now),
            )

    def delete(self, op_id: str) -> bool:
        with closing(self._connect()) as conn, conn:
            cursor = conn.execute("DELETE FROM operations WHERE id = ?", (op_id,))
            return cursor.rowcount > 0

    # -- étape 3 : analyse -------------------------------------------------

    def claim(self, op_id: str, allowed_from: Iterable[Stage], stage: Stage, message: str,
              reclaim_stale: Optional[tuple[Stage, timedelta]] = None) -> bool:
        """Passe l'opération à ``stage`` seulement si elle est dans un état autorisé.

        L'UPDATE conditionnel est atomique : de deux requêtes simultanées, une seule
        obtient la main. ``reclaim_stale=(stage, âge)`` autorise aussi la reprise d'une
        opération restée dans ``stage`` depuis plus de ``âge`` (processus interrompu).
        """
        allowed = [s.value for s in allowed_from]
        condition = f"status IN ({','.join('?' * len(allowed))})"
        params: list = [stage.value, _now(), *allowed]
        if reclaim_stale is not None:
            condition += " OR (status = ? AND updated_at < ?)"
            params += [reclaim_stale[0].value,
                       (datetime.now(timezone.utc) - reclaim_stale[1]).isoformat()]
        with closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                f"UPDATE operations SET status = ?, updated_at = ?, error = NULL "
                f"WHERE id = ? AND ({condition})",
                [params[0], params[1], op_id, *params[2:]],
            )
            if cursor.rowcount == 0:
                return False
            conn.execute(
                "INSERT INTO operation_events (operation_id, stage, message, timestamp)"
                " VALUES (?, ?, ?, ?)",
                (op_id, stage.value, message, params[1]),
            )
        return True

    def save_report(self, op_id: str, verdict: str, analyzer_version: str, report_json: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO analysis_reports (operation_id, verdict, analyzer_version, created_at, report)"
                " VALUES (?, ?, ?, ?, ?) ON CONFLICT(operation_id) DO UPDATE SET"
                " verdict = excluded.verdict, analyzer_version = excluded.analyzer_version,"
                " created_at = excluded.created_at, report = excluded.report",
                (op_id, verdict, analyzer_version, _now(), report_json),
            )

    def get_report(self, op_id: str) -> Optional[str]:
        """Rapport d'analyse (JSON) ou ``None`` s'il n'y en a pas."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT report FROM analysis_reports WHERE operation_id = ?", (op_id,)
            ).fetchone()
        return row["report"] if row else None

    def update_source(self, op_id: str, updates: dict) -> bool:
        """Merge des métadonnées de build/déploiement dans la source de l'opération."""
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT source FROM operations WHERE id = ?", (op_id,)).fetchone()
            if row is None:
                return False
            source = json.loads(row["source"])
            source.update(updates)
            conn.execute(
                "UPDATE operations SET source = ?, updated_at = ? WHERE id = ?",
                (json.dumps(source), _now(), op_id),
            )
        return True

