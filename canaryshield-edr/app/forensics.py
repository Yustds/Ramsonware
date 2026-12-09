"""
Registro forense de CanaryShield EDR.

Persiste en una base SQLite local (``data/forensics.db``) dos tipos de
registros:

* **events**: el feed cronológico que alimenta la consola forense en vivo
  (INFO, WARNING, CRITICAL, SUCCESS).
* **incidents**: incidentes estructurados con marca de tiempo, regla que se
  disparó, archivo afectado, entropía, hash, PID, nombre y ruta del
  ejecutable, línea de comandos, acción tomada y tiempo de respuesta en ms.

SQLite forma parte de la librería estándar de Python, por lo que no requiere
servidor ni conexión a internet.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

LEVELS = ("INFO", "SUCCESS", "WARNING", "CRITICAL")


def now_iso() -> str:
    """Marca de tiempo local con precisión de milisegundos."""
    return datetime.now().isoformat(timespec="milliseconds")


class ForensicsLogger:
    """Registro estructurado y thread-safe de eventos e incidentes."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._create_schema()

    # ------------------------------------------------------------------ schema
    def _create_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS events (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts        TEXT NOT NULL,
                    level     TEXT NOT NULL,
                    category  TEXT NOT NULL,
                    message   TEXT NOT NULL,
                    details   TEXT
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts            TEXT NOT NULL,
                    severity      TEXT NOT NULL,
                    rule          TEXT NOT NULL,
                    file_path     TEXT,
                    entropy       REAL,
                    sha256        TEXT,
                    pid           INTEGER,
                    process_name  TEXT,
                    executable    TEXT,
                    cmdline       TEXT,
                    action        TEXT NOT NULL,
                    reaction_ms   REAL,
                    details       TEXT
                );
                """
            )

    # ------------------------------------------------------------------ events
    def log_event(
        self,
        level: str,
        category: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> int:
        """Añade una línea a la consola forense y devuelve su id."""
        level = level.upper()
        if level not in LEVELS:
            level = "INFO"
        payload = json.dumps(details, ensure_ascii=False) if details else None
        with self._lock, self._conn:
            cursor = self._conn.execute(
                "INSERT INTO events (ts, level, category, message, details) VALUES (?, ?, ?, ?, ?)",
                (now_iso(), level, category, message, payload),
            )
            return int(cursor.lastrowid)

    def get_events(self, after_id: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        """Eventos con id mayor que ``after_id`` (para polling incremental)."""
        with self._lock:
            if after_id <= 0:
                rows = self._conn.execute(
                    "SELECT * FROM (SELECT * FROM events ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
                    (limit,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM events WHERE id > ? ORDER BY id ASC LIMIT ?",
                    (after_id, limit),
                ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    # --------------------------------------------------------------- incidents
    def record_incident(
        self,
        *,
        rule: str,
        action: str,
        severity: str = "CRITICAL",
        file_path: str | None = None,
        entropy: float | None = None,
        sha256: str | None = None,
        pid: int | None = None,
        process_name: str | None = None,
        executable: str | None = None,
        cmdline: str | None = None,
        reaction_ms: float | None = None,
        details: dict[str, Any] | None = None,
    ) -> int:
        """Guarda un incidente estructurado y devuelve su id."""
        payload = json.dumps(details, ensure_ascii=False) if details else None
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO incidents (ts, severity, rule, file_path, entropy, sha256, pid,
                                       process_name, executable, cmdline, action,
                                       reaction_ms, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_iso(), severity, rule, file_path, entropy, sha256, pid,
                    process_name, executable, cmdline, action,
                    None if reaction_ms is None else round(reaction_ms, 2), payload,
                ),
            )
            return int(cursor.lastrowid)

    def get_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        """Incidentes más recientes primero."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        """Totales históricos para los KPIs."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*)                                         AS incidents,
                       SUM(CASE WHEN pid IS NOT NULL THEN 1 ELSE 0 END) AS processes_killed,
                       AVG(reaction_ms)                                 AS avg_reaction_ms,
                       MIN(reaction_ms)                                 AS best_reaction_ms
                FROM incidents
                """
            ).fetchone()
        return {
            "incidents": int(row["incidents"] or 0),
            "processes_killed": int(row["processes_killed"] or 0),
            "avg_reaction_ms": round(row["avg_reaction_ms"], 2) if row["avg_reaction_ms"] else None,
            "best_reaction_ms": round(row["best_reaction_ms"], 2) if row["best_reaction_ms"] else None,
        }

    def export_report(self) -> dict[str, Any]:
        """Informe forense completo (para descarga en JSON)."""
        with self._lock:
            incidents = [self._row_to_dict(r) for r in self._conn.execute(
                "SELECT * FROM incidents ORDER BY id ASC").fetchall()]
            events = [self._row_to_dict(r) for r in self._conn.execute(
                "SELECT * FROM events ORDER BY id ASC").fetchall()]
        return {
            "generated_at": now_iso(),
            "tool": "CanaryShield EDR",
            "summary": self.stats(),
            "incidents": incidents,
            "events": events,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ----------------------------------------------------------------- helpers
    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        if data.get("details"):
            try:
                data["details"] = json.loads(data["details"])
            except (TypeError, ValueError):
                pass
        return data
