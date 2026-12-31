"""Local analyst API for saved SSH and web reviews."""

import logging
import json
import os
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from uuid import uuid4

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.serving import VersionedServingAdapter
from noxalyt.slm.evidence import verified_record
from noxalyt.slm.investigate import DASHBOARD_MODELS, InferenceSettings, OllamaClient
from noxalyt.state.store import SqliteStateStore

from apps.api.auth import LocalAuth, Principal
from apps.api.foundation_routes import create_foundation_router
from apps.api.slm_jobs import InvestigationJobs


def _index(path, key, required):
    records = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            identity = row[key]
            if not isinstance(identity, str) or not identity or identity in records:
                raise ValueError("invalid or duplicate identity")
            if not required <= row.keys():
                raise ValueError("missing required fields")
            records[identity] = row
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"{path.name}:{number}: invalid record ({exc})") from exc
    return records


def _load_source(directory, source):
    required = {"rule_id", "triggered_at", "username", "host", "source_ip", "evidence_ids"}
    alerts = _index(directory / f"{source}-alerts.jsonl", "alert_id", required)
    observations_path = directory / f"{source}-observations.jsonl"
    observations = _index(observations_path, "alert_id", required | {
        "summary", "limitation", "risk_score", "alert_threshold", "signals", "disposition",
    }) if observations_path.is_file() else {}
    if alerts.keys() & observations.keys():
        raise ValueError("duplicate identity across alerts and observations")
    for row in observations.values():
        if (row["disposition"] != "observation" or type(row["risk_score"]) is not int
                or type(row["alert_threshold"]) is not int
                or not 0 <= row["risk_score"] < row["alert_threshold"]
                or not isinstance(row["signals"], dict)
                or not all(isinstance(row[field], str) for field in ("summary", "limitation"))):
            raise ValueError("invalid observation")
    findings = _index(directory / f"{source}-investigations.jsonl", "alert_id",
                      {"finding", "timeline", "limitations", "status", "evidence_ids",
                       "missing_evidence_ids", "unverified_evidence_ids"})
    evidence = json.loads((directory / f"{source}-evidence.json").read_text(encoding="utf-8"))
    if not isinstance(evidence, dict):
        raise ValueError("evidence index must be an object")
    for entry in evidence.values():
        if (not isinstance(entry, dict) or not isinstance(entry.get("raw_sha256"), str)
                or not isinstance(entry.get("raw_refs"), list)):
            raise ValueError("invalid evidence index entry")
        for ref in entry["raw_refs"]:
            if (not isinstance(ref, dict) or not isinstance(ref.get("path"), str)
                    or type(ref.get("line")) is not int or ref["line"] < 1):
                raise ValueError("invalid evidence reference")
    for alert in [*alerts.values(), *observations.values()]:
        refs = alert["evidence_ids"]
        if not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs):
            raise ValueError("invalid alert evidence IDs")
        if not all(isinstance(alert[key], str) for key in
                   ("triggered_at", "username", "host", "source_ip", "rule_id")):
            raise ValueError("invalid alert fields")
    if findings.keys() - alerts.keys():
        raise ValueError("investigation has no matching alert")
    for alert_id, finding in findings.items():
        if (not isinstance(finding["finding"], str) or not isinstance(finding["status"], str)
                or not isinstance(finding["timeline"], list)):
            raise ValueError("invalid investigation fields")
        for key in ("limitations", "evidence_ids", "missing_evidence_ids", "unverified_evidence_ids"):
            if not isinstance(finding[key], list) or not all(isinstance(x, str) for x in finding[key]):
                raise ValueError(f"invalid investigation {key}")
        for item in finding["timeline"]:
            if (not isinstance(item, dict) or
                    not all(isinstance(item.get(key), str) for key in ("event_id", "timestamp", "outcome"))
                    or item["event_id"] not in alerts[alert_id]["evidence_ids"]):
                raise ValueError("invalid investigation timeline")
    return alerts, findings, evidence, observations


def load_batch(directory):
    sources = [source for source in ("ssh", "web")
               if (directory / f"{source}-alerts.jsonl").is_file()]
    if not sources:
        raise ValueError("no SSH or web review bundle found")
    alerts, findings, evidence, observations = {}, {}, {}, {}
    for source in sources:
        for merged, batch in zip((alerts, findings, evidence, observations), _load_source(directory, source)):
            if merged.keys() & batch.keys():
                raise ValueError("duplicate identity across review bundles")
            merged.update(batch)
    return alerts, findings, evidence, observations


class ReviewFeed:
    """Read an immutable, atomically selected shadow batch or a saved review."""

    def __init__(self, data_dir, shadow_dir):
        self.data_dir = data_dir
        self.shadow_dir = shadow_dir
        self.lock = Lock()
        self.batch_name = None
        self.data = ({}, {}, {}, {})
        self.status = {"mode": "shadow" if shadow_dir else "saved",
                       "state": "waiting" if shadow_dir else "ready"}
        if not shadow_dir:
            try:
                self.data = load_batch(data_dir)
            except (OSError, ValueError):
                logging.getLogger(__name__).exception("Could not load analyst batch")
                self.status = {"mode": "saved", "state": "error"}

    def current(self):
        with self.lock:
            if self.shadow_dir:
                self._refresh()
            return self.data, self.status

    def _refresh(self):
        marker = self.shadow_dir / ".latest-batch"
        try:
            name = marker.read_text(encoding="utf-8").strip()
            batches = (self.shadow_dir / "batches").resolve()
            batch = (batches / name).resolve()
            if batch.parent != batches or batch.name != name or not name.startswith("shadow-"):
                raise ValueError("invalid shadow batch pointer")
            if name != self.batch_name:
                status = json.loads((batch / "shadow-status.json").read_text(encoding="utf-8"))
                if not isinstance(status, dict) or status.get("mode") != "shadow" or status.get("batch") != name:
                    raise ValueError("invalid shadow batch status")
                data = load_batch(batch)
                self.data, self.status = data, {**status, "state": "ready"}
                self.batch_name = name
            elif self.status["state"] == "stale":
                self.status = {**self.status, "state": "ready"}
        except (OSError, ValueError, RuntimeError):
            if not self.batch_name and not marker.exists():
                self.status = {"mode": "shadow", "state": "waiting"}
            elif self.batch_name:
                self.status = {**self.status, "state": "stale"}
            else:
                self.status = {"mode": "shadow", "state": "error"}


def _read_record(entry, root):
    record = verified_record(entry, root)
    if record is None:
        raise HTTPException(409, "Original record is missing or has changed.")
    return record


def create_app(data_dir=None, database=None, evidence_root=None, web_dir=None, shadow_dir=None, slm_client=None,
               state_store=None, retrieval_service=None, workflow_runner=None, approval_gate=None,
               sandbox_executor=None, auth=None):
    data_dir = Path(data_dir or os.environ.get("NOXALYT_DATA_DIR", ROOT / "data/samples/ssh/normalized"))
    configured_shadow = shadow_dir or os.environ.get("NOXALYT_SHADOW_DIR")
    shadow_dir = Path(configured_shadow).resolve() if configured_shadow else None
    database = Path(database or os.environ.get("NOXALYT_CASE_DB", ROOT / "data/local/cases.sqlite3"))
    evidence_root = Path(evidence_root or os.environ.get("NOXALYT_EVIDENCE_ROOT", ROOT)).resolve()
    web_dir = Path(web_dir or ROOT / "apps/web/dist")
    auth = auth if auth is not None else LocalAuth.from_env()
    viewer = auth.dependency("viewer")
    analyst = auth.dependency("analyst")
    app = FastAPI(title="Noxalyt Analyst Console")

    feed = ReviewFeed(data_dir, shadow_dir)

    def current_batch():
        data, status = feed.current()
        if status["state"] == "error":
            raise HTTPException(503, "The review batch could not be loaded. Check the server logs.")
        return data

    database.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            snapshot TEXT NOT NULL
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS cases_created ON cases(created_at DESC, case_id)")

    store = state_store or SqliteStateStore(database)
    if retrieval_service is None:
        backend = os.environ.get("NOXALYT_RETRIEVAL_BACKEND", "fake").strip().lower()
        if backend == "local":
            from noxalyt.retrieval.factory import create_retrieval_service_from_env
            retrieval_service = create_retrieval_service_from_env()
        elif backend != "fake":
            raise ValueError("NOXALYT_RETRIEVAL_BACKEND must be fake or local")
    profile_path = os.environ.get("NOXALYT_SERVING_PROFILE")
    if profile_path and slm_client is None:
        from noxalyt.agents.runner import StatefulWorkflowRunner
        from noxalyt.serving.providers import create_client, load_profile

        profile = load_profile(profile_path)
        model = profile.alias
        client = create_client(profile)
        if workflow_runner is None:
            workflow_runner = StatefulWorkflowRunner(store, evidence_root=evidence_root, inference=client)
    else:
        model = os.environ.get("NOXALYT_SLM_MODEL", "mist")
        if model not in DASHBOARD_MODELS:
            raise ValueError("The dashboard SLM must be mist or qwen-small.")
        port = int(os.environ.get("NOXALYT_OLLAMA_PORT", "11434"))
        client = VersionedServingAdapter(slm_client or OllamaClient(InferenceSettings(port=port)))
    app.include_router(create_foundation_router(
        database, state_store=store, retrieval_service=retrieval_service,
        workflow_runner=workflow_runner, approval_gate=approval_gate,
        sandbox_executor=sandbox_executor, auth=auth,
    ))

    jobs = InvestigationJobs(database, client, model, evidence_root)

    def lookup(records, item_id, label):
        if item_id not in records:
            raise HTTPException(404, f"{label} not found.")
        return records[item_id]

    def case_record(row):
        if row is None:
            raise HTTPException(404, "Case not found.")
        case_id, created_at, snapshot = row
        return {"case_id": case_id, "created_at": created_at, **json.loads(snapshot)}

    def get_case(case_id):
        with closing(sqlite3.connect(database)) as db:
            row = db.execute("SELECT case_id, created_at, snapshot FROM cases WHERE case_id = ?",
                             (case_id,)).fetchone()
        return case_record(row)

    def evidence_response(event_id, alert, mapping):
        if event_id not in alert["evidence_ids"]:
            raise HTTPException(404, "This record is not cited here.")
        return {"event_id": event_id, **_read_record(mapping.get(event_id, {}), evidence_root)}

    def ordered(records):
        return sorted(records.values(), key=lambda row: (row["triggered_at"], row["alert_id"]), reverse=True)

    @app.get("/api/status")
    def feed_status(_principal: Principal = Depends(viewer)):
        _, status = feed.current()
        return status

    @app.get("/api/alerts")
    def list_alerts(q: str = Query("", max_length=128), offset: int = Query(0, ge=0),
                    limit: int = Query(25, ge=1, le=100),
                    _principal: Principal = Depends(viewer)):
        alerts, _, _, _ = current_batch()
        needle = q.strip().casefold()
        matches = [a for a in ordered(alerts) if any(needle in a[key].casefold()
                                                    for key in ("username", "host", "source_ip"))]
        return {"items": matches[offset:offset + limit], "total": len(matches)}

    @app.get("/api/observations")
    def list_observations(offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100),
                          _principal: Principal = Depends(viewer)):
        _, _, _, observations = current_batch()
        return {"items": ordered(observations)[offset:offset + limit], "total": len(observations)}

    @app.get("/api/observations/{item_id}")
    def observation_detail(item_id: str, _principal: Principal = Depends(viewer)):
        _, _, _, observations = current_batch()
        return {"alert": lookup(observations, item_id, "Observation"), "investigation": None, "case_id": None}

    @app.get("/api/observations/{item_id}/evidence/{event_id}")
    def observation_evidence(item_id: str, event_id: str,
                             _principal: Principal = Depends(viewer)):
        _, _, evidence, observations = current_batch()
        return evidence_response(event_id, lookup(observations, item_id, "Observation"), evidence)

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: str, _principal: Principal = Depends(viewer)):
        alerts, findings, _, _ = current_batch()
        alert = lookup(alerts, alert_id, "Alert")
        with closing(sqlite3.connect(database)) as db:
            row = db.execute("SELECT case_id FROM cases WHERE alert_id = ?", (alert_id,)).fetchone()
        return {"alert": alert, "investigation": findings.get(alert_id), "case_id": row[0] if row else None}

    @app.get("/api/alerts/{alert_id}/evidence/{event_id}")
    def alert_evidence(alert_id: str, event_id: str, _principal: Principal = Depends(viewer)):
        alerts, _, evidence, _ = current_batch()
        return evidence_response(event_id, lookup(alerts, alert_id, "Alert"), evidence)

    @app.post("/api/alerts/{alert_id}/case")
    def open_case(alert_id: str, response: Response,
                  _principal: Principal = Depends(analyst)):
        if shadow_dir:
            raise HTTPException(409, "Shadow alerts are read-only.")
        alerts, findings, evidence, _ = current_batch()
        alert = lookup(alerts, alert_id, "Alert")
        snapshot = {
            "alert": alert,
            "investigation": findings.get(alert_id),
            "evidence": {event_id: evidence[event_id] for event_id in alert["evidence_ids"]
                         if event_id in evidence},
        }
        with closing(sqlite3.connect(database)) as db, db:
            result = db.execute(
                """INSERT INTO cases(case_id, alert_id, created_at, snapshot) VALUES (?, ?, ?, ?)
                   ON CONFLICT(alert_id) DO NOTHING""",
                (str(uuid4()), alert_id, datetime.now(timezone.utc).isoformat(), json.dumps(snapshot)),
            )
            row = db.execute("SELECT case_id FROM cases WHERE alert_id = ?", (alert_id,)).fetchone()
        response.status_code = 201 if result.rowcount else 200
        response.headers["Location"] = f"/api/cases/{row[0]}"
        return {"case_id": row[0]}

    @app.get("/api/cases")
    def list_cases(offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100),
                   _principal: Principal = Depends(viewer)):
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN")
            total = db.execute("SELECT count(*) FROM cases").fetchone()[0]
            rows = db.execute(
                """SELECT case_id, created_at, snapshot FROM cases
                   ORDER BY created_at DESC, case_id LIMIT ? OFFSET ?""", (limit, offset)
            ).fetchall()
        items = []
        for row in rows:
            case = case_record(row)
            items.append({"case_id": case["case_id"], "created_at": case["created_at"], "alert": case["alert"]})
        return {"items": items, "total": total}

    @app.get("/api/cases/{case_id}")
    def case_detail(case_id: str, _principal: Principal = Depends(viewer)):
        case = get_case(case_id)
        return {key: value for key, value in case.items() if key != "evidence"}

    @app.get("/api/cases/{case_id}/slm-investigations")
    def saved_investigations(case_id: str, _principal: Principal = Depends(viewer)):
        get_case(case_id)
        return {"items": jobs.list(case_id)}

    @app.post("/api/cases/{case_id}/slm-investigations", status_code=202)
    def start_investigation(case_id: str, tasks: BackgroundTasks,
                            _principal: Principal = Depends(analyst)):
        if shadow_dir:
            raise HTTPException(409, "Shadow mode is read-only.")
        case = get_case(case_id)
        job = jobs.start(case_id)
        if job is None:
            raise HTTPException(409, "A local investigation is already running.")
        tasks.add_task(jobs.run, job["run_id"], case)
        return job

    @app.get("/api/cases/{case_id}/evidence/{event_id}")
    def case_evidence(case_id: str, event_id: str, _principal: Principal = Depends(viewer)):
        case = get_case(case_id)
        return evidence_response(event_id, case["alert"], case["evidence"])

    if (web_dir / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=web_dir / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        @app.get("/alerts", include_in_schema=False)
        @app.get("/observations", include_in_schema=False)
        @app.get("/cases", include_in_schema=False)
        @app.get("/alerts/{item_id}", include_in_schema=False)
        @app.get("/observations/{item_id}", include_in_schema=False)
        @app.get("/cases/{item_id}", include_in_schema=False)
        def console(item_id: str | None = None):
            return FileResponse(web_dir / "index.html")

    return app
