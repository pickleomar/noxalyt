"""Versioned SQLite persistence for Phase 1 case/workflow/audit state."""

from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from noxalyt.contracts import (
    ActionProposal,
    ApprovalDecision,
    AuditEvent,
    ExecutionReceipt,
    InvestigationResult,
    WorkflowConfig,
)

SCHEMA_VERSION = 2


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True)


def _load(value: str | None) -> Any:
    return json.loads(value) if value is not None else None


_MIGRATIONS = (
    (1, (
        """CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            snapshot TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS cases_created ON cases(created_at DESC, case_id)",
        """CREATE TABLE IF NOT EXISTS workflow_runs (
            run_id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL,
            config_json TEXT NOT NULL,
            result_json TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS workflow_runs_case ON workflow_runs(case_id, created_at DESC)",
        """CREATE TABLE IF NOT EXISTS action_proposals (
            proposal_id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            action_type TEXT NOT NULL,
            target TEXT NOT NULL,
            parameters_json TEXT NOT NULL,
            evidence_ids_json TEXT NOT NULL,
            rationale TEXT NOT NULL,
            risk TEXT NOT NULL,
            status TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS action_proposals_case ON action_proposals(case_id, created_at DESC)",
        """CREATE TABLE IF NOT EXISTS approval_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            proposal_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            actor TEXT NOT NULL,
            decided_at TEXT NOT NULL,
            reason TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS approval_decisions_proposal ON approval_decisions(proposal_id, id)",
        """CREATE TABLE IF NOT EXISTS execution_receipts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            proposal_id TEXT NOT NULL,
            status TEXT NOT NULL,
            outcome TEXT NOT NULL,
            verification_refs_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS execution_receipts_proposal ON execution_receipts(proposal_id, id)",
        """CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            case_id TEXT,
            event_type TEXT NOT NULL,
            payload_ref TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            payload_json TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS audit_events_case ON audit_events(case_id, id)",
        "CREATE INDEX IF NOT EXISTS audit_events_run ON audit_events(run_id, id)",
    )),
    (2, (
        """CREATE TABLE IF NOT EXISTS workflow_checkpoints (
            checkpoint_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            case_id TEXT NOT NULL,
            sequence INTEGER NOT NULL,
            node TEXT NOT NULL,
            status TEXT NOT NULL,
            state_json TEXT NOT NULL,
            state_sha256 TEXT NOT NULL,
            config_json TEXT NOT NULL,
            config_hash TEXT NOT NULL,
            case_snapshot_sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(run_id, sequence)
        )""",
        "CREATE INDEX IF NOT EXISTS workflow_checkpoints_run ON workflow_checkpoints(run_id, sequence)",
        """CREATE TABLE IF NOT EXISTS workflow_run_locks (
            run_id TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            acquired_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )""",
    )),
)


class SqliteStateStore:
    """Persist case snapshots, workflow runs, proposals, decisions, and audit.

    This implements the Phase 1 ``CaseStore`` and ``AuditStore`` boundaries.
    The existing ``cases`` table is preserved byte-for-byte at the schema level
    so the analyst API remains backward compatible.
    """

    def __init__(self, database: str | Path):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.ensure_schema()

    def _connect(self):
        return sqlite3.connect(self.database)

    def ensure_schema(self) -> None:
        with closing(self._connect()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            )""")
            applied = {row[0] for row in db.execute("SELECT version FROM schema_migrations")}
            for version, statements in _MIGRATIONS:
                if version in applied:
                    continue
                for statement in statements:
                    db.execute(statement)
                db.execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                    (version, _now()),
                )

    def schema_versions(self) -> list[int]:
        with closing(self._connect()) as db:
            return [row[0] for row in db.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            )]

    # Existing case store compatibility ---------------------------------

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT case_id, created_at, snapshot FROM cases WHERE case_id = ?",
                (case_id,),
            ).fetchone()
        if row is None:
            return None
        return {"case_id": row[0], "created_at": row[1], **json.loads(row[2])}

    # Workflow runs and proposals ---------------------------------------

    def save_workflow_run(self, config: WorkflowConfig, result: InvestigationResult) -> None:
        created_at = _now()
        with closing(self._connect()) as db, db:
            db.execute(
                """INSERT INTO workflow_runs
                   (run_id, case_id, created_at, status, config_json, result_json)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(run_id) DO UPDATE SET
                     case_id = excluded.case_id,
                     status = excluded.status,
                     config_json = excluded.config_json,
                     result_json = excluded.result_json""",
                (result.run_id, result.case_id, created_at, result.status,
                 _dump(asdict(config)), _dump(asdict(result))),
            )
            for proposal in result.proposed_actions:
                self._upsert_proposal(db, result.run_id, created_at, proposal)

    def _upsert_proposal(self, db, run_id: str, created_at: str,
                         proposal: ActionProposal) -> None:
        db.execute(
            """INSERT INTO action_proposals
               (proposal_id, case_id, run_id, created_at, action_type, target,
                parameters_json, evidence_ids_json, rationale, risk, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(proposal_id) DO UPDATE SET
                 case_id = excluded.case_id,
                 run_id = excluded.run_id,
                 action_type = excluded.action_type,
                 target = excluded.target,
                 parameters_json = excluded.parameters_json,
                 evidence_ids_json = excluded.evidence_ids_json,
                 rationale = excluded.rationale,
                 risk = excluded.risk,
                 status = excluded.status""",
            (proposal.proposal_id, proposal.case_id, run_id, created_at,
             proposal.action_type, proposal.target, _dump(proposal.parameters),
             _dump(proposal.evidence_ids), proposal.rationale, proposal.risk,
             proposal.status),
        )

    def list_workflow_runs(self, case_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT run_id, case_id, created_at, status, config_json, result_json
                   FROM workflow_runs WHERE case_id = ?
                   ORDER BY created_at DESC, run_id""",
                (case_id,),
            ).fetchall()
        return [self._run_from_row(row) for row in rows]

    def get_workflow_run(self, run_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT run_id, case_id, created_at, status, config_json, result_json
                   FROM workflow_runs WHERE run_id = ?""",
                (run_id,),
            ).fetchone()
        return self._run_from_row(row) if row else None

    @staticmethod
    def _run_from_row(row) -> dict[str, Any]:
        return {
            "run_id": row[0], "case_id": row[1], "created_at": row[2],
            "status": row[3], "config": _load(row[4]), "result": _load(row[5]),
        }

    def get_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT proposal_id, case_id, run_id, created_at, action_type,
                          target, parameters_json, evidence_ids_json, rationale,
                          risk, status
                   FROM action_proposals WHERE proposal_id = ?""",
                (proposal_id,),
            ).fetchone()
        return self._proposal_from_row(row) if row else None

    def list_proposals(self, case_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT proposal_id, case_id, run_id, created_at, action_type,
                          target, parameters_json, evidence_ids_json, rationale,
                          risk, status
                   FROM action_proposals WHERE case_id = ?
                   ORDER BY created_at DESC, proposal_id""",
                (case_id,),
            ).fetchall()
        return [self._proposal_from_row(row) for row in rows]

    @staticmethod
    def _proposal_from_row(row) -> dict[str, Any]:
        return {
            "proposal_id": row[0], "case_id": row[1], "run_id": row[2],
            "created_at": row[3], "action_type": row[4], "target": row[5],
            "parameters": _load(row[6]), "evidence_ids": _load(row[7]),
            "rationale": row[8], "risk": row[9], "status": row[10],
        }

    # Approval decisions and execution receipts ------------------------

    def save_approval(self, decision: ApprovalDecision, *,
                      proposal_status: str | None = None) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                """INSERT INTO approval_decisions
                   (proposal_id, decision, actor, decided_at, reason)
                   VALUES (?, ?, ?, ?, ?)""",
                (decision.proposal_id, decision.decision, decision.actor,
                 decision.timestamp, decision.reason),
            )
            if proposal_status is not None:
                db.execute(
                    "UPDATE action_proposals SET status = ? WHERE proposal_id = ?",
                    (proposal_status, decision.proposal_id),
                )

    def list_approvals(self, proposal_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT proposal_id, decision, actor, decided_at, reason
                   FROM approval_decisions WHERE proposal_id = ? ORDER BY id""",
                (proposal_id,),
            ).fetchall()
        return [{
            "proposal_id": row[0], "decision": row[1], "actor": row[2],
            "timestamp": row[3], "reason": row[4],
        } for row in rows]

    def save_receipt(self, receipt: ExecutionReceipt, *,
                     proposal_status: str | None = None) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                """INSERT INTO execution_receipts
                   (proposal_id, status, outcome, verification_refs_json, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (receipt.proposal_id, receipt.status, receipt.outcome,
                 _dump(receipt.verification_refs), receipt.timestamp),
            )
            if proposal_status is not None:
                db.execute(
                    "UPDATE action_proposals SET status = ? WHERE proposal_id = ?",
                    (proposal_status, receipt.proposal_id),
                )

    def list_receipts(self, proposal_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT proposal_id, status, outcome, verification_refs_json, created_at
                   FROM execution_receipts WHERE proposal_id = ? ORDER BY id""",
                (proposal_id,),
            ).fetchall()
        return [{
            "proposal_id": row[0], "status": row[1], "outcome": row[2],
            "verification_refs": _load(row[3]), "timestamp": row[4],
        } for row in rows]

    # Workflow checkpoints and run leases --------------------------------

    @staticmethod
    def _checkpoint_summary(row) -> dict[str, Any]:
        return {
            "checkpoint_id": row[0], "run_id": row[1], "case_id": row[2],
            "sequence": row[3], "node": row[4], "status": row[5],
            "state_sha256": row[6], "config_hash": row[7],
            "case_snapshot_sha256": row[8], "created_at": row[9],
        }

    def save_workflow_checkpoint(
        self,
        *,
        run_id: str,
        case_id: str,
        sequence: int,
        node: str,
        status: str,
        state: dict[str, Any],
        config: dict[str, Any],
        case_snapshot_sha256: str,
    ) -> dict[str, Any]:
        """Persist one completed workflow step, idempotently for a sequence."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if type(sequence) is not int or sequence < 1:
            raise ValueError("sequence must be a positive integer")
        if not isinstance(node, str) or not node.strip():
            raise ValueError("node must be a non-empty string")
        if not isinstance(status, str) or not status.strip():
            raise ValueError("status must be a non-empty string")
        if not isinstance(state, dict):
            raise ValueError("state must be a JSON object")
        if not isinstance(config, dict):
            raise ValueError("config must be a JSON object")
        if not isinstance(case_snapshot_sha256, str) or not case_snapshot_sha256:
            raise ValueError("case_snapshot_sha256 is required")

        state_json = _dump(state)
        state_sha256 = hashlib.sha256(state_json.encode("utf-8")).hexdigest()
        # Keep checkpoint config hashing identical to canonical workflow
        # config hashes produced by the agent state helpers.
        config_json = json.dumps(config, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        config_hash = hashlib.sha256(config_json.encode("utf-8")).hexdigest()
        checkpoint_id = f"{run_id}:{sequence:04d}"
        created_at = _now()

        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                existing = db.execute(
                    """SELECT checkpoint_id, state_sha256
                       FROM workflow_checkpoints
                       WHERE run_id = ? AND sequence = ?""",
                    (run_id, sequence),
                ).fetchone()
                if existing is not None:
                    if existing[1] != state_sha256:
                        raise ValueError(
                            "A checkpoint already exists for this run/sequence with different state."
                        )
                    db.rollback()
                    return self.get_checkpoint(existing[0])
                db.execute(
                    """INSERT INTO workflow_checkpoints
                       (checkpoint_id, run_id, case_id, sequence, node, status,
                        state_json, state_sha256, config_json, config_hash,
                        case_snapshot_sha256, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (checkpoint_id, run_id, case_id, sequence, node, status,
                     state_json, state_sha256, config_json, config_hash,
                     case_snapshot_sha256, created_at),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
        return self.get_checkpoint(checkpoint_id)

    def get_checkpoint(self, checkpoint_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT checkpoint_id, run_id, case_id, sequence, node, status,
                          state_json, state_sha256, config_json, config_hash,
                          case_snapshot_sha256, created_at
                   FROM workflow_checkpoints WHERE checkpoint_id = ?""",
                (checkpoint_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"Checkpoint not found: {checkpoint_id}")
        state_json = row[6]
        actual_hash = hashlib.sha256(state_json.encode("utf-8")).hexdigest()
        if actual_hash != row[7]:
            raise ValueError("Checkpoint state integrity check failed.")
        config_json = row[8]
        if hashlib.sha256(config_json.encode("utf-8")).hexdigest() != row[9]:
            raise ValueError("Checkpoint config integrity check failed.")
        return {
            **self._checkpoint_summary((row[0], row[1], row[2], row[3], row[4],
                                        row[5], row[7], row[9], row[10], row[11])),
            "state": _load(state_json),
            "config": _load(config_json),
        }

    def list_workflow_checkpoints(self, run_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT checkpoint_id, run_id, case_id, sequence, node, status,
                          state_sha256, config_hash, case_snapshot_sha256, created_at
                   FROM workflow_checkpoints WHERE run_id = ?
                   ORDER BY sequence""",
                (run_id,),
            ).fetchall()
        return [self._checkpoint_summary(row) for row in rows]

    def get_latest_checkpoint(self, run_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT checkpoint_id FROM workflow_checkpoints
                   WHERE run_id = ? ORDER BY sequence DESC LIMIT 1""",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        return self.get_checkpoint(row[0])

    def acquire_run_lock(self, run_id: str, owner: str, *,
                         ttl_seconds: int = 300) -> bool:
        if not run_id or not owner or type(ttl_seconds) is not int or ttl_seconds < 1:
            raise ValueError("run_id, owner, and a positive ttl_seconds are required")
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=ttl_seconds)
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT owner, expires_at FROM workflow_run_locks WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if row is not None and row[0] != owner:
                    try:
                        current_expiry = datetime.fromisoformat(row[1])
                    except (TypeError, ValueError):
                        current_expiry = now
                    if current_expiry > now:
                        db.rollback()
                        return False
                db.execute(
                    """INSERT INTO workflow_run_locks
                       (run_id, owner, acquired_at, expires_at)
                       VALUES (?, ?, ?, ?)
                       ON CONFLICT(run_id) DO UPDATE SET
                         owner = excluded.owner,
                         acquired_at = excluded.acquired_at,
                         expires_at = excluded.expires_at""",
                    (run_id, owner, now.isoformat(), expires.isoformat()),
                )
                db.commit()
                return True
            except Exception:
                db.rollback()
                raise

    def release_run_lock(self, run_id: str, owner: str) -> bool:
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                "DELETE FROM workflow_run_locks WHERE run_id = ? AND owner = ?",
                (run_id, owner),
            )
        return cursor.rowcount > 0

    # Audit trail --------------------------------------------------------

    def append_audit(self, event: AuditEvent, payload: dict | None = None) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                """INSERT INTO audit_events
                   (run_id, case_id, event_type, payload_ref, timestamp, payload_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (event.run_id, event.case_id, event.event_type, event.payload_ref,
                 event.timestamp, _dump(payload) if payload is not None else None),
            )

    def list_audit_events(self, *, case_id: str | None = None,
                          run_id: str | None = None) -> list[dict[str, Any]]:
        clauses, params = [], []
        if case_id is not None:
            clauses.append("case_id = ?")
            params.append(case_id)
        if run_id is not None:
            clauses.append("run_id = ?")
            params.append(run_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with closing(self._connect()) as db:
            rows = db.execute(
                f"""SELECT id, run_id, case_id, event_type, payload_ref, timestamp,
                           payload_json
                    FROM audit_events {where} ORDER BY id""",
                params,
            ).fetchall()
        return [{
            "event_id": row[0], "run_id": row[1], "case_id": row[2],
            "event_type": row[3], "payload_ref": row[4], "timestamp": row[5],
            "payload": _load(row[6]),
        } for row in rows]
