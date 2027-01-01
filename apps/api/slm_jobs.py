"""Persistent, single-worker investigation jobs for the local console."""

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import sqlite3
from uuid import uuid4

from noxalyt.llmops.registry import record_slm_investigation
from noxalyt.slm.evidence import build_packet
from noxalyt.slm.investigate import InvestigationError


def _now():
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class JobInference:
    client: object
    model: str
    profile_id: str | None = None


class InvestigationJobs:
    def __init__(self, database, client=None, model=None, evidence_root=None, *,
                 state_store=None, serving_manager=None):
        if serving_manager is None and (client is None or model is None):
            raise ValueError("client and model are required without a serving manager")
        self.database = database
        self.client = client
        self.model = model
        self.serving_manager = serving_manager
        self.evidence_root = evidence_root
        self.state_store = state_store
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS slm_investigations (
                run_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, created_at TEXT NOT NULL,
                model TEXT NOT NULL, state TEXT NOT NULL, result TEXT, error TEXT
            )""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(slm_investigations)")}
            if "config_json" not in columns:
                db.execute("ALTER TABLE slm_investigations ADD COLUMN config_json TEXT")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS slm_one_running
                        ON slm_investigations(state) WHERE state = 'running'""")
            interrupted = db.execute(
                """SELECT run_id, case_id, model, config_json FROM slm_investigations
                   WHERE state='running'"""
            ).fetchall()
            db.execute(
                """UPDATE slm_investigations SET state='failed', error='The server restarted during this run.'
                   WHERE state='running'"""
            )
        for run_id, case_id, model, config_json in interrupted:
            config = None
            if config_json:
                try:
                    config = json.loads(config_json)
                except ValueError:
                    config = None
            if not isinstance(config, dict):
                config = self._fallback_config(model)
            self._record(
                run_id, case_id, model, state="failed", result=None,
                error="The server restarted during this run.", config=config,
            )

    def _fallback_config(self, model):
        if self.serving_manager is None:
            return self._config_for(self.client, model)
        return {"model_alias": model, "prompt_version": "unknown"}

    def capture(self):
        if self.serving_manager is not None:
            snapshot = self.serving_manager.current()
            return JobInference(snapshot.adapter, snapshot.profile.alias, snapshot.profile_id)
        return JobInference(self.client, self.model, None)

    @staticmethod
    def _config_for(client, model):
        config_fn = getattr(client, "config", None)
        if callable(config_fn):
            try:
                config = config_fn(model)
                metadata = config.metadata() if hasattr(config, "metadata") else config
                if isinstance(metadata, dict):
                    return metadata
            except Exception:
                pass
        return {"model_alias": model, "prompt_version": "unknown"}

    def _record(self, run_id, case_id, model, *, state, result=None, error=None,
                failure_metrics=None, config=None):
        if self.state_store is None:
            return
        try:
            record_slm_investigation(
                self.state_store,
                run_id=run_id,
                case_id=case_id,
                model=model,
                config=config if isinstance(config, dict) else self._fallback_config(model),
                state=state,
                result=result,
                error=error,
                failure_metrics=failure_metrics,
            )
        except Exception:
            logging.getLogger(__name__).exception("Could not record LLMOps SLM run: %s", run_id)

    def list(self, case_id):
        with closing(sqlite3.connect(self.database)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT * FROM slm_investigations WHERE case_id=? ORDER BY created_at DESC LIMIT 25", (case_id,)
            ).fetchall()
        return [{
            **{key: row[key] for key in row.keys() if key != "config_json"},
            "result": json.loads(row["result"]) if row["result"] else None,
        } for row in rows]

    def start(self, case_id, snapshot=None):
        inference = snapshot or self.capture()
        config = self._config_for(inference.client, inference.model)
        run_id, created_at = str(uuid4()), _now()
        with closing(sqlite3.connect(self.database)) as db, db:
            row = db.execute(
                """INSERT INTO slm_investigations(run_id, case_id, created_at, model, state, config_json)
                   VALUES (?, ?, ?, ?, 'running', ?) ON CONFLICT DO NOTHING""",
                (run_id, case_id, created_at, inference.model, json.dumps(config, sort_keys=True)),
            )
            if not row.rowcount:
                return None
        self._record(run_id, case_id, inference.model, state="running", config=config)
        return {"run_id": run_id, "case_id": case_id, "created_at": created_at,
                "model": inference.model, "state": "running", "result": None, "error": None}

    def _resolve_snapshot(self, config, model, snapshot):
        if snapshot is not None:
            return snapshot
        if self.serving_manager is not None:
            fingerprint = config.get("profile_sha256") if isinstance(config, dict) else None
            if isinstance(fingerprint, str):
                resolved = self.serving_manager.for_fingerprint(fingerprint)
                if resolved is not None:
                    return JobInference(resolved.adapter, resolved.profile.alias, resolved.profile_id)
            return self.capture()
        return JobInference(self.client, model, None)

    def run(self, run_id, case, snapshot=None):
        error, result, failure_metrics = None, None, None
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute(
                "SELECT case_id, model, config_json FROM slm_investigations WHERE run_id = ?", (run_id,)
            ).fetchone()
        case_id = row[0] if row else case.get("case_id")
        model = row[1] if row else (snapshot.model if snapshot else self.model)
        config = None
        if row and row[2]:
            try:
                config = json.loads(row[2])
            except ValueError:
                config = None
        if not isinstance(config, dict):
            config = self._fallback_config(model)
        inference = self._resolve_snapshot(config, model, snapshot)
        try:
            packet = build_packet(case["alert"]["evidence_ids"], case["evidence"], self.evidence_root)
            result = inference.client.investigate(model, packet)
        except InvestigationError as exc:
            error = str(exc)
            if isinstance(exc.metrics, dict):
                failure_metrics = dict(exc.metrics)
        except Exception:
            logging.getLogger(__name__).exception("Local investigation job failed: %s", run_id)
            error = "The investigation failed while preparing or processing the case."
        state = "failed" if error else "complete"
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "UPDATE slm_investigations SET state=?, result=?, error=? WHERE run_id=? AND state='running'",
                (state, json.dumps(result) if result else None, error, run_id),
            )
        if case_id:
            self._record(
                run_id, case_id, model, state=state, result=result, error=error,
                failure_metrics=failure_metrics, config=config,
            )
