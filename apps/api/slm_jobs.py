"""Persistent, single-worker investigation jobs for the local console."""

from contextlib import closing
from datetime import datetime, timezone
import json
import logging
import sqlite3
from uuid import uuid4

from noxalyt.slm.evidence import build_packet
from noxalyt.slm.investigate import InvestigationError


def _now():
    return datetime.now(timezone.utc).isoformat()


class InvestigationJobs:
    def __init__(self, database, client, model, evidence_root):
        self.database = database
        self.client = client
        self.model = model
        self.evidence_root = evidence_root
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS slm_investigations (
                run_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, created_at TEXT NOT NULL,
                model TEXT NOT NULL, state TEXT NOT NULL, result TEXT, error TEXT
            )""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS slm_one_running
                        ON slm_investigations(state) WHERE state = 'running'""")
            db.execute(
                """UPDATE slm_investigations SET state='failed', error='The server restarted during this run.'
                   WHERE state='running'"""
            )

    def list(self, case_id):
        with closing(sqlite3.connect(self.database)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT * FROM slm_investigations WHERE case_id=? ORDER BY created_at DESC LIMIT 25", (case_id,)
            ).fetchall()
        return [{**dict(row), "result": json.loads(row["result"]) if row["result"] else None} for row in rows]

    def start(self, case_id):
        run_id, created_at = str(uuid4()), _now()
        with closing(sqlite3.connect(self.database)) as db, db:
            row = db.execute(
                """INSERT INTO slm_investigations(run_id, case_id, created_at, model, state)
                   VALUES (?, ?, ?, ?, 'running') ON CONFLICT DO NOTHING""",
                (run_id, case_id, created_at, self.model),
            )
            if not row.rowcount:
                return None
        return {"run_id": run_id, "case_id": case_id, "created_at": created_at,
                "model": self.model, "state": "running", "result": None, "error": None}

    def run(self, run_id, case):
        error, result = None, None
        try:
            packet = build_packet(case["alert"]["evidence_ids"], case["evidence"], self.evidence_root)
            result = self.client.investigate(self.model, packet)
        except InvestigationError as exc:
            error = str(exc)
        except Exception:
            logging.getLogger(__name__).exception("Local investigation job failed: %s", run_id)
            error = "The investigation failed while preparing or processing the case."
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "UPDATE slm_investigations SET state=?, result=?, error=? WHERE run_id=? AND state='running'",
                ("failed" if error else "complete", json.dumps(result) if result else None, error, run_id),
            )
