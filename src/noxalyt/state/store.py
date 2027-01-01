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
    RunRecord,
    WorkflowConfig,
)
from noxalyt.llmops.config import config_identity
from noxalyt.response.policy import proposal_sha256

SCHEMA_VERSION = 5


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
    (3, (
        "ALTER TABLE action_proposals ADD COLUMN proposal_sha256 TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE action_proposals ADD COLUMN proposal_version INTEGER NOT NULL DEFAULT 1",
        "ALTER TABLE approval_decisions ADD COLUMN proposal_sha256 TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE execution_receipts ADD COLUMN proposal_sha256 TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE execution_receipts ADD COLUMN idempotency_key TEXT",
        "CREATE INDEX IF NOT EXISTS action_proposals_sha256 ON action_proposals(proposal_sha256)",
        """CREATE UNIQUE INDEX IF NOT EXISTS execution_receipts_idempotency
           ON execution_receipts(idempotency_key) WHERE idempotency_key IS NOT NULL""",
        """CREATE TABLE IF NOT EXISTS execution_claims (
            idempotency_key TEXT PRIMARY KEY,
            proposal_id TEXT NOT NULL,
            proposal_sha256 TEXT NOT NULL,
            claimed_at TEXT NOT NULL
        )""",
    )),
    (4, (
        """CREATE TABLE IF NOT EXISTS llmops_config_versions (
            config_version TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            config_json TEXT NOT NULL,
            config_sha256 TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS llmops_config_versions_kind ON llmops_config_versions(kind, created_at DESC)",
        """CREATE TABLE IF NOT EXISTS llmops_runs (
            run_id TEXT PRIMARY KEY,
            config_version TEXT NOT NULL,
            source_type TEXT NOT NULL,
            source_ref TEXT,
            dataset TEXT NOT NULL,
            model TEXT NOT NULL,
            prompt_version TEXT NOT NULL,
            retrieval_mode TEXT NOT NULL,
            agent_mode TEXT NOT NULL,
            status TEXT NOT NULL,
            metrics_json TEXT NOT NULL,
            failures_json TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS llmops_runs_created ON llmops_runs(created_at DESC, run_id)",
        "CREATE INDEX IF NOT EXISTS llmops_runs_source ON llmops_runs(source_type, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS llmops_runs_config ON llmops_runs(config_version)",
        "CREATE INDEX IF NOT EXISTS audit_events_event_type ON audit_events(event_type, id)",
    )),
    (5, (
        """CREATE TABLE cases_v5 (
            case_id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL DEFAULT 'legacy',
            alert_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            snapshot TEXT NOT NULL,
            UNIQUE(source_id, alert_id)
        )""",
        """INSERT INTO cases_v5(case_id, source_id, alert_id, created_at, snapshot)
           SELECT case_id, 'legacy', alert_id, created_at, snapshot FROM cases""",
        "DROP TABLE cases",
        "ALTER TABLE cases_v5 RENAME TO cases",
        "CREATE INDEX IF NOT EXISTS cases_created ON cases(created_at DESC, case_id)",
        "CREATE INDEX IF NOT EXISTS cases_source_alert ON cases(source_id, alert_id)",
        """CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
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
            self._backfill_proposal_hashes(db)

    @staticmethod
    def _proposal_from_columns(row) -> ActionProposal:
        return ActionProposal(
            proposal_id=row[0],
            case_id=row[1],
            action_type=row[2],
            target=row[3],
            parameters=_load(row[4]),
            evidence_ids=_load(row[5]),
            rationale=row[6],
            risk=row[7],
            status=row[8],
        )

    def _backfill_proposal_hashes(self, db) -> None:
        """Fill version-3 hashes for proposals created before schema migration 3."""
        rows = db.execute(
            """SELECT proposal_id, case_id, action_type, target, parameters_json,
                      evidence_ids_json, rationale, risk, status, proposal_sha256
               FROM action_proposals WHERE proposal_sha256 = ''"""
        ).fetchall()
        for row in rows:
            try:
                digest = proposal_sha256(self._proposal_from_columns(row))
            except (TypeError, ValueError):
                continue
            db.execute(
                "UPDATE action_proposals SET proposal_sha256 = ?, proposal_version = 1 WHERE proposal_id = ?",
                (digest, row[0]),
            )
        db.execute(
            """UPDATE approval_decisions
               SET proposal_sha256 = coalesce((
                   SELECT action_proposals.proposal_sha256
                   FROM action_proposals
                   WHERE action_proposals.proposal_id = approval_decisions.proposal_id
               ), '')
               WHERE proposal_sha256 = ''"""
        )
        db.execute(
            """UPDATE execution_receipts
               SET proposal_sha256 = coalesce((
                   SELECT action_proposals.proposal_sha256
                   FROM action_proposals
                   WHERE action_proposals.proposal_id = execution_receipts.proposal_id
               ), '')
               WHERE proposal_sha256 = ''"""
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
        digest = proposal_sha256(proposal)
        existing = db.execute(
            "SELECT proposal_sha256, proposal_version FROM action_proposals WHERE proposal_id = ?",
            (proposal.proposal_id,),
        ).fetchone()
        if existing is None:
            db.execute(
                """INSERT INTO action_proposals
                   (proposal_id, case_id, run_id, created_at, action_type, target,
                    parameters_json, evidence_ids_json, rationale, risk, status,
                    proposal_sha256, proposal_version)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (proposal.proposal_id, proposal.case_id, run_id, created_at,
                 proposal.action_type, proposal.target, _dump(proposal.parameters),
                 _dump(proposal.evidence_ids), proposal.rationale, proposal.risk,
                 proposal.status, digest, 1),
            )
            return
        if existing[0] == digest:
            # Resuming a workflow must not reset an already-decided proposal.
            return
        db.execute(
            """UPDATE action_proposals SET
                 case_id = ?, run_id = ?, created_at = ?, action_type = ?, target = ?,
                 parameters_json = ?, evidence_ids_json = ?, rationale = ?, risk = ?,
                 status = 'proposed', proposal_sha256 = ?, proposal_version = ?
               WHERE proposal_id = ?""",
            (proposal.case_id, run_id, created_at, proposal.action_type, proposal.target,
             _dump(proposal.parameters), _dump(proposal.evidence_ids), proposal.rationale,
             proposal.risk, digest, existing[1] + 1, proposal.proposal_id),
        )

    def revise_proposal(self, proposal_id: str, proposal: ActionProposal) -> dict[str, Any]:
        """Replace proposal content with a new version, invalidating old approvals."""
        if proposal.proposal_id != proposal_id:
            raise ValueError("proposal identity cannot be changed")
        current = self.get_proposal(proposal_id)
        if current is None:
            raise KeyError(f"Proposal not found: {proposal_id}")
        if current["status"] in {"executed", "failed"}:
            raise ValueError("an executed or failed proposal cannot be revised")
        digest = proposal_sha256(proposal)
        if digest == current["proposal_sha256"] and current["proposal_hash_valid"]:
            return current
        with closing(self._connect()) as db, db:
            db.execute(
                """UPDATE action_proposals SET
                     case_id = ?, action_type = ?, target = ?, parameters_json = ?,
                     evidence_ids_json = ?, rationale = ?, risk = ?,
                     status = 'proposed', proposal_sha256 = ?, proposal_version = ?
                   WHERE proposal_id = ?""",
                (proposal.case_id, proposal.action_type, proposal.target,
                 _dump(proposal.parameters), _dump(proposal.evidence_ids), proposal.rationale,
                 proposal.risk, digest, current["proposal_version"] + 1, proposal_id),
            )
        return self.get_proposal(proposal_id)

    def _proposal_row(self, db, proposal_id: str):
        return db.execute(
            """SELECT proposal_id, case_id, action_type, target, parameters_json,
                      evidence_ids_json, rationale, risk, status,
                      proposal_sha256, proposal_version, run_id, created_at
               FROM action_proposals WHERE proposal_id = ?""",
            (proposal_id,),
        ).fetchone()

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
            row = self._proposal_row(db, proposal_id)
        return self._proposal_from_row(row) if row else None

    def list_proposals(self, case_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT proposal_id, case_id, action_type, target, parameters_json,
                          evidence_ids_json, rationale, risk, status,
                          proposal_sha256, proposal_version, run_id, created_at
                   FROM action_proposals WHERE case_id = ?
                   ORDER BY created_at DESC, proposal_id""",
                (case_id,),
            ).fetchall()
        return [self._proposal_from_row(row) for row in rows]

    def _proposal_from_row(self, row) -> dict[str, Any]:
        proposal = self._proposal_from_columns(row)
        stored_hash = row[9] or ""
        try:
            computed_hash = proposal_sha256(proposal)
        except (TypeError, ValueError):
            computed_hash = ""
        return {
            "proposal_id": proposal.proposal_id,
            "case_id": proposal.case_id,
            "run_id": row[11],
            "created_at": row[12],
            "action_type": proposal.action_type,
            "target": proposal.target,
            "parameters": proposal.parameters,
            "evidence_ids": proposal.evidence_ids,
            "rationale": proposal.rationale,
            "risk": proposal.risk,
            "status": proposal.status,
            "proposal_sha256": stored_hash,
            "proposal_version": row[10],
            "proposal_hash_valid": bool(computed_hash) and computed_hash == stored_hash,
        }

    # Approval decisions and execution receipts ------------------------

    def save_approval(self, decision: ApprovalDecision, *,
                      proposal_status: str | None = None) -> dict[str, Any]:
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                row = self._proposal_row(db, decision.proposal_id)
                if row is None:
                    raise KeyError(f"Proposal not found: {decision.proposal_id}")
                if not isinstance(decision.actor, str) or not decision.actor.strip():
                    raise ValueError("actor is required")
                proposal = self._proposal_from_columns(row)
                current_hash = proposal_sha256(proposal)
                if row[9] != current_hash:
                    raise ValueError("proposal content integrity check failed")
                approval_hash = (
                    current_hash if decision.proposal_sha256 is None
                    else decision.proposal_sha256
                )
                if approval_hash != current_hash:
                    raise ValueError("approval does not match current proposal content")
                if decision.decision not in {"approved", "rejected"}:
                    raise ValueError("decision must be approved or rejected")
                if row[8] != "proposed":
                    raise ValueError("proposal is not awaiting a decision")
                if proposal_status is not None:
                    cursor = db.execute(
                        "UPDATE action_proposals SET status = ? WHERE proposal_id = ? AND status = 'proposed'",
                        (proposal_status, decision.proposal_id),
                    )
                    if cursor.rowcount != 1:
                        raise ValueError("proposal is not awaiting a decision")
                db.execute(
                    """INSERT INTO approval_decisions
                       (proposal_id, decision, actor, decided_at, reason, proposal_sha256)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (decision.proposal_id, decision.decision, decision.actor,
                     decision.timestamp, decision.reason, approval_hash),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
        return self.get_proposal(decision.proposal_id)

    def list_approvals(self, proposal_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT proposal_id, decision, actor, decided_at, reason, proposal_sha256
                   FROM approval_decisions WHERE proposal_id = ? ORDER BY id""",
                (proposal_id,),
            ).fetchall()
        return [{
            "proposal_id": row[0], "decision": row[1], "actor": row[2],
            "timestamp": row[3], "reason": row[4], "proposal_sha256": row[5],
        } for row in rows]

    def _receipt_row(self, db, *, proposal_id: str | None = None,
                     proposal_sha256_value: str | None = None,
                     idempotency_key: str | None = None):
        if idempotency_key is not None:
            return db.execute(
                """SELECT proposal_id, status, outcome, verification_refs_json,
                          created_at, proposal_sha256, idempotency_key
                   FROM execution_receipts WHERE idempotency_key = ?""",
                (idempotency_key,),
            ).fetchone()
        return db.execute(
            """SELECT proposal_id, status, outcome, verification_refs_json,
                      created_at, proposal_sha256, idempotency_key
               FROM execution_receipts
               WHERE proposal_id = ? AND proposal_sha256 = ?
               ORDER BY id LIMIT 1""",
            (proposal_id, proposal_sha256_value),
        ).fetchone()

    @staticmethod
    def _receipt_from_row(row) -> dict[str, Any]:
        return {
            "proposal_id": row[0], "status": row[1], "outcome": row[2],
            "verification_refs": _load(row[3]), "timestamp": row[4],
            "proposal_sha256": row[5], "idempotency_key": row[6],
        }

    def get_receipt(self, proposal_id: str, proposal_sha256_value: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = self._receipt_row(db, proposal_id=proposal_id,
                                    proposal_sha256_value=proposal_sha256_value)
        return self._receipt_from_row(row) if row else None

    def claim_execution(self, idempotency_key: str, proposal_id: str,
                        proposal_sha256_value: str) -> tuple[bool, dict[str, Any] | None]:
        """Atomically claim one proposal execution; return an existing receipt if present."""
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                existing = self._receipt_row(db, idempotency_key=idempotency_key)
                if existing is not None:
                    db.rollback()
                    return False, self._receipt_from_row(existing)
                claim = db.execute(
                    "SELECT 1 FROM execution_claims WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if claim is not None:
                    db.rollback()
                    return False, None
                db.execute(
                    """INSERT INTO execution_claims
                       (idempotency_key, proposal_id, proposal_sha256, claimed_at)
                       VALUES (?, ?, ?, ?)""",
                    (idempotency_key, proposal_id, proposal_sha256_value, _now()),
                )
                db.commit()
                return True, None
            except Exception:
                db.rollback()
                raise

    def release_execution_claim(self, idempotency_key: str) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                "DELETE FROM execution_claims WHERE idempotency_key = ?",
                (idempotency_key,),
            )

    def save_receipt(self, receipt: ExecutionReceipt, *,
                     proposal_status: str | None = None) -> dict[str, Any]:
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                row = self._proposal_row(db, receipt.proposal_id)
                if row is None:
                    raise KeyError(f"Proposal not found: {receipt.proposal_id}")
                proposal = self._proposal_from_columns(row)
                current_hash = proposal_sha256(proposal)
                if row[9] != current_hash:
                    raise ValueError("proposal content integrity check failed")
                receipt_hash = (
                    current_hash if receipt.proposal_sha256 is None
                    else receipt.proposal_sha256
                )
                if receipt_hash != current_hash:
                    raise ValueError("execution receipt does not match current proposal content")
                idempotency_key = receipt.idempotency_key or f"{receipt.proposal_id}:{current_hash}"
                existing = self._receipt_row(db, idempotency_key=idempotency_key)
                if existing is not None:
                    db.rollback()
                    return self._receipt_from_row(existing)
                if row[8] != "approved":
                    raise ValueError("proposal must be approved before execution")
                db.execute(
                    """INSERT INTO execution_receipts
                       (proposal_id, status, outcome, verification_refs_json,
                        created_at, proposal_sha256, idempotency_key)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (receipt.proposal_id, receipt.status, receipt.outcome,
                     _dump(receipt.verification_refs), receipt.timestamp,
                     receipt_hash, idempotency_key),
                )
                if proposal_status is not None:
                    db.execute(
                        "UPDATE action_proposals SET status = ? WHERE proposal_id = ?",
                        (proposal_status, receipt.proposal_id),
                    )
                db.execute(
                    "DELETE FROM execution_claims WHERE idempotency_key = ?",
                    (idempotency_key,),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
        saved = self.get_receipt(receipt.proposal_id, receipt_hash)
        if saved is None:
            raise RuntimeError("execution receipt was not persisted")
        return saved

    def list_receipts(self, proposal_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT proposal_id, status, outcome, verification_refs_json,
                          created_at, proposal_sha256, idempotency_key
                   FROM execution_receipts WHERE proposal_id = ? ORDER BY id""",
                (proposal_id,),
            ).fetchall()
        return [self._receipt_from_row(row) for row in rows]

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

    # LLMOps configuration versions and runs -----------------------------

    @staticmethod
    def _config_version_from_row(row) -> dict[str, Any]:
        return {
            "config_version": row[0],
            "kind": row[1],
            "config": _load(row[2]),
            "config_sha256": row[3],
            "created_at": row[4],
        }

    def save_config_version(self, *, kind: str, config: dict[str, Any]) -> dict[str, Any]:
        """Persist an immutable content-addressed configuration version."""
        config_version, config_sha256, canonical = config_identity(kind, config)
        created_at = _now()
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                existing = db.execute(
                    """SELECT config_version, kind, config_json, config_sha256, created_at
                       FROM llmops_config_versions WHERE config_version = ?""",
                    (config_version,),
                ).fetchone()
                if existing is not None:
                    if existing[3] != config_sha256:
                        raise ValueError("configuration version hash collision")
                    db.rollback()
                    return self._config_version_from_row(existing)
                db.execute(
                    """INSERT INTO llmops_config_versions
                       (config_version, kind, config_json, config_sha256, created_at)
                       VALUES (?, ?, ?, ?, ?)""",
                    (config_version, kind.strip(), canonical, config_sha256, created_at),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
        return self.get_config_version(config_version)

    def get_config_version(self, config_version: str) -> dict[str, Any] | None:
        if not isinstance(config_version, str) or not config_version.strip():
            return None
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT config_version, kind, config_json, config_sha256, created_at
                   FROM llmops_config_versions WHERE config_version = ?""",
                (config_version,),
            ).fetchone()
        return self._config_version_from_row(row) if row else None

    def list_config_versions(self, *, limit: int = 50,
                             offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer between 1 and 100")
        if type(offset) is not int or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        with closing(self._connect()) as db:
            total = db.execute("SELECT count(*) FROM llmops_config_versions").fetchone()[0]
            rows = db.execute(
                """SELECT config_version, kind, config_json, config_sha256, created_at
                   FROM llmops_config_versions
                   ORDER BY created_at DESC, config_version LIMIT ? OFFSET ?""",
                (limit, offset),
            ).fetchall()
        return [self._config_version_from_row(row) for row in rows], total

    @staticmethod
    def _llmops_run_from_row(row, *, include_detail: bool = False) -> dict[str, Any]:
        result = {
            "run_id": row[0],
            "config_version": row[1],
            "source_type": row[2],
            "source_ref": row[3],
            "dataset": row[4],
            "model": row[5],
            "prompt_version": row[6],
            "retrieval_mode": row[7],
            "agent_mode": row[8],
            "status": row[9],
            "metrics": _load(row[10]),
            "failures": _load(row[11]),
            "created_at": row[13],
            "updated_at": row[14],
        }
        if include_detail:
            result["detail"] = _load(row[12])
        return result

    def save_llmops_run(
        self,
        record: RunRecord,
        *,
        source_type: str,
        status: str,
        source_ref: str | None = None,
        detail: dict[str, Any] | None = None,
        audit_event: AuditEvent | None = None,
        audit_payload: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Upsert one redacted run record; return ``(saved, inserted)``."""
        if not isinstance(record, RunRecord):
            raise ValueError("record must be a RunRecord")
        required = {
            "run_id": record.run_id,
            "config_version": record.config_version,
            "source_type": source_type,
            "dataset": record.dataset,
            "model": record.model,
            "prompt_version": record.prompt_version,
            "retrieval_mode": record.retrieval_mode,
            "agent_mode": record.agent_mode,
            "status": status,
        }
        for name, value in required.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if source_ref is not None and (not isinstance(source_ref, str) or not source_ref.strip()):
            raise ValueError("source_ref must be a non-empty string or null")
        if not isinstance(record.metrics, dict):
            raise ValueError("metrics must be a JSON object")
        if (not isinstance(record.failures, list)
                or not all(isinstance(item, str) for item in record.failures)):
            raise ValueError("failures must be a list of strings")
        if detail is not None and not isinstance(detail, dict):
            raise ValueError("detail must be a JSON object or null")
        if audit_event is not None:
            if not isinstance(audit_event, AuditEvent):
                raise ValueError("audit_event must be an AuditEvent")
            if audit_event.run_id != record.run_id:
                raise ValueError("audit_event run_id must match the run record")
        if audit_payload is not None and not isinstance(audit_payload, dict):
            raise ValueError("audit_payload must be a JSON object or null")

        now = _now()
        timestamp = created_at or now
        detail_json = _dump(detail or {})
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                config_exists = db.execute(
                    "SELECT 1 FROM llmops_config_versions WHERE config_version = ?",
                    (record.config_version,),
                ).fetchone()
                if config_exists is None:
                    raise ValueError("run references an unknown configuration version")
                existing = db.execute(
                    "SELECT 1 FROM llmops_runs WHERE run_id = ?", (record.run_id,)
                ).fetchone()
                if existing is None:
                    db.execute(
                        """INSERT INTO llmops_runs
                           (run_id, config_version, source_type, source_ref, dataset,
                            model, prompt_version, retrieval_mode, agent_mode, status,
                            metrics_json, failures_json, detail_json, created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (record.run_id, record.config_version, source_type.strip(),
                         source_ref, record.dataset, record.model, record.prompt_version,
                         record.retrieval_mode, record.agent_mode, status,
                         _dump(record.metrics), _dump(record.failures), detail_json,
                         timestamp, now),
                    )
                    if audit_event is not None:
                        db.execute(
                            """INSERT INTO audit_events
                               (run_id, case_id, event_type, payload_ref, timestamp, payload_json)
                               VALUES (?, ?, ?, ?, ?, ?)""",
                            (audit_event.run_id, audit_event.case_id, audit_event.event_type,
                             audit_event.payload_ref, audit_event.timestamp,
                             _dump(audit_payload) if audit_payload is not None else None),
                        )
                else:
                    db.execute(
                        """UPDATE llmops_runs SET
                             config_version = ?, source_type = ?, source_ref = ?, dataset = ?,
                             model = ?, prompt_version = ?, retrieval_mode = ?, agent_mode = ?,
                             status = ?, metrics_json = ?, failures_json = ?, detail_json = ?,
                             updated_at = ?
                           WHERE run_id = ?""",
                        (record.config_version, source_type.strip(), source_ref, record.dataset,
                         record.model, record.prompt_version, record.retrieval_mode,
                         record.agent_mode, status, _dump(record.metrics), _dump(record.failures),
                         detail_json, now, record.run_id),
                    )
                db.commit()
            except Exception:
                db.rollback()
                raise
        saved = self.get_llmops_run(record.run_id)
        if saved is None:
            raise RuntimeError("LLMOps run was not persisted")
        return saved, existing is None

    def get_llmops_run(self, run_id: str) -> dict[str, Any] | None:
        if not isinstance(run_id, str) or not run_id.strip():
            return None
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT run_id, config_version, source_type, source_ref, dataset,
                          model, prompt_version, retrieval_mode, agent_mode, status,
                          metrics_json, failures_json, detail_json, created_at, updated_at
                   FROM llmops_runs WHERE run_id = ?""",
                (run_id,),
            ).fetchone()
        return self._llmops_run_from_row(row, include_detail=True) if row else None

    def list_llmops_runs(
        self,
        *,
        source_type: str | None = None,
        dataset: str | None = None,
        model: str | None = None,
        config_version: str | None = None,
        status: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer between 1 and 100")
        if type(offset) is not int or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        clauses, params = [], []
        for column, value in (
            ("source_type", source_type), ("dataset", dataset), ("model", model),
            ("config_version", config_version), ("status", status),
        ):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with closing(self._connect()) as db:
            total = db.execute(
                f"SELECT count(*) FROM llmops_runs {where}", params
            ).fetchone()[0]
            rows = db.execute(
                f"""SELECT run_id, config_version, source_type, source_ref, dataset,
                           model, prompt_version, retrieval_mode, agent_mode, status,
                           metrics_json, failures_json, detail_json, created_at, updated_at
                    FROM llmops_runs {where}
                    ORDER BY created_at DESC, run_id LIMIT ? OFFSET ?""",
                [*params, limit, offset],
            ).fetchall()
        return [self._llmops_run_from_row(row) for row in rows], total

    # Audit trail --------------------------------------------------------

    # Local application settings ----------------------------------------

    def get_setting(self, key: str) -> Any | None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("setting key must be a non-empty string")
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT value_json FROM app_settings WHERE key = ?", (key,)
            ).fetchone()
        return _load(row[0]) if row is not None else None

    def set_setting(self, key: str, value: Any) -> None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("setting key must be a non-empty string")
        with closing(self._connect()) as db, db:
            db.execute(
                """INSERT INTO app_settings(key, value_json, updated_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(key) DO UPDATE SET
                     value_json = excluded.value_json,
                     updated_at = excluded.updated_at""",
                (key, _dump(value), _now()),
            )

    def delete_setting(self, key: str) -> None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("setting key must be a non-empty string")
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM app_settings WHERE key = ?", (key,))

    def append_audit(self, event: AuditEvent, payload: dict | None = None) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                """INSERT INTO audit_events
                   (run_id, case_id, event_type, payload_ref, timestamp, payload_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (event.run_id, event.case_id, event.event_type, event.payload_ref,
                 event.timestamp, _dump(payload) if payload is not None else None),
            )

    @staticmethod
    def _audit_where(*, case_id: str | None = None, run_id: str | None = None,
                     event_type: str | None = None) -> tuple[str, list[Any]]:
        clauses, params = [], []
        if case_id is not None:
            clauses.append("case_id = ?")
            params.append(case_id)
        if run_id is not None:
            clauses.append("run_id = ?")
            params.append(run_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where, params

    def list_audit_events(self, *, case_id: str | None = None,
                          run_id: str | None = None,
                          event_type: str | None = None,
                          limit: int | None = None,
                          offset: int = 0) -> list[dict[str, Any]]:
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError("limit must be a positive integer or null")
        if type(offset) is not int or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        where, params = self._audit_where(
            case_id=case_id, run_id=run_id, event_type=event_type
        )
        with closing(self._connect()) as db:
            rows = db.execute(
                f"""SELECT id, run_id, case_id, event_type, payload_ref, timestamp,
                           payload_json
                    FROM audit_events {where} ORDER BY id LIMIT ? OFFSET ?""",
                [*params, -1 if limit is None else limit, offset],
            ).fetchall()
        return [{
            "event_id": row[0], "run_id": row[1], "case_id": row[2],
            "event_type": row[3], "payload_ref": row[4], "timestamp": row[5],
            "payload": _load(row[6]),
        } for row in rows]

    def count_audit_events(self, *, case_id: str | None = None,
                           run_id: str | None = None,
                           event_type: str | None = None) -> int:
        where, params = self._audit_where(
            case_id=case_id, run_id=run_id, event_type=event_type
        )
        with closing(self._connect()) as db:
            return int(db.execute(
                f"SELECT count(*) FROM audit_events {where}", params
            ).fetchone()[0])
