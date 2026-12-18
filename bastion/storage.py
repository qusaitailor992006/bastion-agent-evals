from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator, List

from .models import EvalRunReport


DEFAULT_DB_PATH = os.environ.get(
    "BASTION_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "bastion.db"),
)


class BastionStore:
    """SQLite WAL store for CI/CD red-team evaluation runs and release gate audit history."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS eval_runs (
                    eval_run_id TEXT PRIMARY KEY,
                    release_gate TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def save_eval_run(self, report: EvalRunReport) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO eval_runs (eval_run_id, release_gate, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (report.eval_run_id, report.release_gate, report.model_dump_json(), report.created_at),
            )

    def list_eval_runs(self, limit: int = 20) -> List[EvalRunReport]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM eval_runs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [EvalRunReport.model_validate_json(r["payload_json"]) for r in rows]
