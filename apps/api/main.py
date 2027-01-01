"""Local analyst API for saved SSH, Market web, and ENPCS reviews."""

import json
import logging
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
from noxalyt.slm.evidence import case_projection, verified_record
from noxalyt.slm.investigate import DASHBOARD_MODELS, InferenceSettings, OllamaClient
from noxalyt.state.store import SqliteStateStore

from apps.api.audit_routes import create_audit_router
from apps.api.auth import LocalAuth, Principal
from apps.api.catalog import (
    SourceBundleError,
    SourceCatalog,
    SourceNotFound,
    load_batch,
    summary_for_single_batch,
)
from apps.api.config import env_path
from apps.api.foundation_routes import create_foundation_router
from apps.api.graph_intelligence_routes import create_graph_intelligence_router
from apps.api.graph_repository import LazyNeo4jSnapshotRepository
from apps.api.knowledge_routes import create_knowledge_router
from apps.api.serving_manager import ServingManager, ServingProfileError
from apps.api.serving_routes import create_serving_router
from apps.api.slm_jobs import InvestigationJobs
from noxalyt.graph_intelligence import GraphIntelligenceService
from noxalyt.knowledge.explorer import KnowledgeGraphExplorer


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
               sandbox_executor=None, auth=None, graph_repository=None, data_root=None,
               serving_manager=None):
    configured_shadow = shadow_dir if shadow_dir is not None else os.environ.get("NOXALYT_SHADOW_DIR", "").strip()
    shadow_path = None
    if configured_shadow:
        shadow_value = Path(configured_shadow)
        if not shadow_value.is_absolute():
            shadow_value = ROOT / shadow_value
        shadow_path = shadow_value.resolve()

    legacy_data_dir = None
    catalog = None
    if shadow_path is not None:
        if data_dir is not None:
            legacy_data_dir = Path(data_dir)
        else:
            env_data_dir = os.environ.get("NOXALYT_DATA_DIR", "").strip()
            legacy_data_dir = (env_path("NOXALYT_DATA_DIR", ROOT / "data/samples/ssh/normalized")
                               if env_data_dir else ROOT / "data/samples/ssh/normalized")
    elif data_dir is not None:
        legacy_data_dir = Path(data_dir)
    elif data_root is not None:
        root_path = Path(data_root)
        if not root_path.is_absolute():
            root_path = ROOT / root_path
        root_path = root_path.resolve()
        if not root_path.is_dir():
            raise ValueError("NOXALYT_DATA_ROOT must point to an existing directory.")
        catalog = SourceCatalog(root_path)
    else:
        env_data_dir = os.environ.get("NOXALYT_DATA_DIR", "").strip()
        env_data_root = os.environ.get("NOXALYT_DATA_ROOT", "").strip()
        if env_data_dir:
            legacy_data_dir = env_path("NOXALYT_DATA_DIR", ROOT / "data/samples/ssh/normalized")
        elif env_data_root:
            root_path = env_path("NOXALYT_DATA_ROOT", ROOT / "data")
            if not root_path.is_dir():
                raise ValueError("NOXALYT_DATA_ROOT must point to an existing directory.")
            catalog = SourceCatalog(root_path)
        else:
            legacy_data_dir = ROOT / "data/samples/ssh/normalized"

    if catalog is not None:
        feed = None
    else:
        feed = ReviewFeed(legacy_data_dir, shadow_path)

    if database is not None:
        database = Path(database)
    else:
        database = env_path("NOXALYT_CASE_DB", ROOT / "data/local/cases.sqlite3")
    if evidence_root is not None:
        evidence_root = Path(evidence_root).resolve()
    else:
        evidence_root = env_path("NOXALYT_EVIDENCE_ROOT", ROOT)
    if web_dir is not None:
        web_dir = Path(web_dir)
    else:
        web_dir = env_path("NOXALYT_WEB_DIR", ROOT / "apps/web/dist")
    auth = auth if auth is not None else LocalAuth.from_env()
    viewer = auth.dependency("viewer")
    analyst = auth.dependency("analyst")
    app = FastAPI(title="Noxalyt Analyst Console")
    app.state.catalog = catalog
    app.state.serving_manager = None

    def current_batch():
        data, status = feed.current()
        if status["state"] == "error":
            raise HTTPException(503, "The review batch could not be loaded. Check the server logs.")
        return data

    database.parent.mkdir(parents=True, exist_ok=True)
    store = state_store or SqliteStateStore(database)
    if retrieval_service is None:
        backend = os.environ.get("NOXALYT_RETRIEVAL_BACKEND", "fake").strip().lower()
        if backend == "local":
            from noxalyt.retrieval.factory import create_retrieval_service_from_env
            retrieval_service = create_retrieval_service_from_env()
        elif backend != "fake":
            raise ValueError("NOXALYT_RETRIEVAL_BACKEND must be fake or local")

    profile_env = os.environ.get("NOXALYT_SERVING_PROFILE", "").strip()
    workflow_factory = None
    manager = serving_manager
    if manager is None and profile_env and slm_client is None:
        profile_path = env_path("NOXALYT_SERVING_PROFILE", profile_env)
        profiles_env = os.environ.get("NOXALYT_SERVING_PROFILES_DIR", "").strip()
        profiles_dir = (
            env_path("NOXALYT_SERVING_PROFILES_DIR", ROOT / "experiments/inference/profiles")
            if profiles_env else profile_path.parent
        )
        try:
            manager = ServingManager(profiles_dir, profile_path, store=store)
        except ServingProfileError as exc:
            raise ValueError(str(exc)) from exc
    app.state.serving_manager = manager

    if manager is not None and slm_client is None:
        from noxalyt.agents.runner import StatefulWorkflowRunner

        initial = manager.current()
        model = initial.profile.alias
        client = initial.adapter
        if workflow_runner is None:
            def workflow_factory(snapshot=None):
                selected = snapshot if snapshot is not None else manager.current()
                return StatefulWorkflowRunner(
                    store,
                    propose_action=True,
                    evidence_root=evidence_root,
                    inference=selected.adapter,
                )
    else:
        model = os.environ.get("NOXALYT_SLM_MODEL", "mist").strip() or "mist"
        if model not in DASHBOARD_MODELS:
            raise ValueError("The dashboard SLM must be mist or qwen-small.")
        port_raw = os.environ.get("NOXALYT_OLLAMA_PORT", "11434").strip() or "11434"
        try:
            port = int(port_raw)
        except ValueError:
            raise ValueError("NOXALYT_OLLAMA_PORT must be an integer.") from None
        if not 1 <= port <= 65535:
            raise ValueError("NOXALYT_OLLAMA_PORT must be between 1 and 65535.")
        client = VersionedServingAdapter(slm_client or OllamaClient(InferenceSettings(port=port)))

    app.include_router(create_foundation_router(
        database, state_store=store, retrieval_service=retrieval_service,
        workflow_runner=workflow_runner, inference_manager=manager,
        workflow_factory=workflow_factory, approval_gate=approval_gate,
        sandbox_executor=sandbox_executor, auth=auth,
    ))
    app.include_router(create_audit_router(
        database, state_store=store, auth=auth,
    ))
    app.include_router(create_serving_router(
        manager, state_store=store, auth=auth,
    ))
    graph_repo = graph_repository if graph_repository is not None else LazyNeo4jSnapshotRepository.from_env()
    explorer = KnowledgeGraphExplorer(graph_repo)
    graph_intelligence = GraphIntelligenceService(graph_repo)
    app.include_router(create_knowledge_router(explorer, auth=auth))
    app.include_router(create_graph_intelligence_router(graph_intelligence, auth=auth))

    jobs = InvestigationJobs(
        database, client, model, evidence_root, state_store=store,
        serving_manager=manager if slm_client is None else None,
    )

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

    def augmented(alert, source):
        return {
            **alert,
            "source_id": source.source_id,
            "source_label": source.label,
            "lab": source.lab,
            "lab_label": source.lab_label,
            "run_id": source.run_id,
        }

    def catalog_source(source_id):
        try:
            return catalog.get(source_id)
        except SourceNotFound as exc:
            raise HTTPException(404, "Source not found.") from exc

    def catalog_bundle(source_id):
        try:
            return catalog.load(source_id)
        except SourceNotFound as exc:
            raise HTTPException(404, "Source not found.") from exc
        except SourceBundleError as exc:
            raise HTTPException(503, str(exc)) from exc

    def catalog_aggregate():
        entries, unavailable = [], []
        for summary in catalog.list_sources():
            if summary.kind == "none":
                if summary.state == "error":
                    unavailable.append({"source_id": summary.source_id,
                                        "error": summary.error or "Source unavailable."})
                continue
            try:
                data, source = catalog.load(summary.source_id)
            except (SourceBundleError, SourceNotFound) as exc:
                unavailable.append({"source_id": summary.source_id, "error": str(exc)})
                continue
            entries.append((data, source))
        return entries, unavailable

    def resolve_catalog_item(record_key, item_id, source_id):
        if source_id:
            data, source = catalog_bundle(source_id)
            alerts, findings, evidence, observations = data
            records = alerts if record_key == "alerts" else observations
            if item_id not in records:
                raise HTTPException(404, f"{'Alert' if record_key == 'alerts' else 'Observation'} not found.")
            return records[item_id], data, source
        entries, unavailable = catalog_aggregate()
        matches = []
        for data, source in entries:
            records = data[0] if record_key == "alerts" else data[3]
            if item_id in records:
                matches.append((records[item_id], data, source))
        if len(matches) > 1:
            raise HTTPException(409, "This item exists in multiple sources; specify source.")
        if not matches:
            if unavailable:
                raise HTTPException(503, "One or more source bundles could not be loaded.")
            raise HTTPException(404, f"{'Alert' if record_key == 'alerts' else 'Observation'} not found.")
        return matches[0]

    @app.get("/api/session")
    def session(principal: Principal = Depends(viewer)):
        return {
            "auth_enabled": auth.enabled,
            "actor": principal.actor,
            "role": principal.role,
            "permissions": {
                "view": True,
                "analyze": principal.role in {"analyst", "admin"},
                "admin": principal.role == "admin",
            },
        }

    @app.get("/api/status")
    def feed_status(_principal: Principal = Depends(viewer)):
        if catalog is not None:
            summaries = catalog.summaries()
            known_events = [item["events"] for item in summaries if type(item["events"]) is int]
            return {
                "mode": "sources",
                "state": "ready",
                "sources": len(summaries),
                "alerts": sum(item["alerts"] for item in summaries),
                "observations": sum(item["observations"] for item in summaries),
                "events": sum(known_events) if known_events else None,
            }
        _, status = feed.current()
        return status

    @app.get("/api/sources")
    def list_sources(_principal: Principal = Depends(viewer)):
        if catalog is not None:
            return {"mode": "sources", "items": catalog.summaries()}
        data, status = feed.current()
        return {
            "mode": status.get("mode", "saved"),
            "items": [summary_for_single_batch(data, status)],
        }

    @app.get("/api/alerts")
    def list_alerts(q: str = Query("", max_length=128), offset: int = Query(0, ge=0),
                    limit: int = Query(25, ge=1, le=100),
                    source: str | None = Query(None, max_length=200),
                    _principal: Principal = Depends(viewer)):
        needle = q.strip().casefold()
        if catalog is not None:
            unavailable = []
            if source:
                data, selected = catalog_bundle(source)
                entries = [(data, selected)]
            else:
                entries, unavailable = catalog_aggregate()
            matches = []
            for data, selected in entries:
                for alert in data[0].values():
                    row = augmented(alert, selected)
                    if any(needle in row[key].casefold() for key in ("username", "host", "source_ip")):
                        matches.append((alert["triggered_at"], alert["alert_id"], row))
            matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
            body = {"items": [item[2] for item in matches[offset:offset + limit]],
                    "total": len(matches)}
            if unavailable:
                body["unavailable_sources"] = unavailable
            return body
        alerts, _, _, _ = current_batch()
        matches = [a for a in ordered(alerts) if any(needle in a[key].casefold()
                                                    for key in ("username", "host", "source_ip"))]
        return {"items": matches[offset:offset + limit], "total": len(matches)}

    @app.get("/api/observations")
    def list_observations(offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100),
                          source: str | None = Query(None, max_length=200),
                          _principal: Principal = Depends(viewer)):
        if catalog is not None:
            unavailable = []
            if source:
                data, selected = catalog_bundle(source)
                entries = [(data, selected)]
            else:
                entries, unavailable = catalog_aggregate()
            matches = []
            for data, selected in entries:
                for observation in data[3].values():
                    matches.append((
                        observation["triggered_at"], observation["alert_id"],
                        augmented(observation, selected),
                    ))
            matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
            body = {"items": [item[2] for item in matches[offset:offset + limit]],
                    "total": len(matches)}
            if unavailable:
                body["unavailable_sources"] = unavailable
            return body
        _, _, _, observations = current_batch()
        return {"items": ordered(observations)[offset:offset + limit], "total": len(observations)}

    @app.get("/api/observations/{item_id}")
    def observation_detail(item_id: str, source: str | None = Query(None, max_length=200),
                           _principal: Principal = Depends(viewer)):
        if catalog is not None:
            observation, data, selected = resolve_catalog_item("observations", item_id, source)
            return {
                "alert": augmented(observation, selected),
                "investigation": None,
                "case_id": None,
                "source": selected.summary(),
            }
        _, _, _, observations = current_batch()
        return {"alert": lookup(observations, item_id, "Observation"), "investigation": None, "case_id": None}

    @app.get("/api/observations/{item_id}/evidence/{event_id}")
    def observation_evidence(item_id: str, event_id: str,
                             source: str | None = Query(None, max_length=200),
                             _principal: Principal = Depends(viewer)):
        if catalog is not None:
            observation, data, selected = resolve_catalog_item("observations", item_id, source)
            return evidence_response(event_id, augmented(observation, selected), data[2])
        _, _, evidence, observations = current_batch()
        return evidence_response(event_id, lookup(observations, item_id, "Observation"), evidence)

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: str, source: str | None = Query(None, max_length=200),
                     _principal: Principal = Depends(viewer)):
        if catalog is not None:
            alert, data, selected = resolve_catalog_item("alerts", alert_id, source)
            findings, evidence, observations = data[1], data[2], data[3]
            with closing(sqlite3.connect(database)) as db:
                row = db.execute(
                    "SELECT case_id FROM cases WHERE source_id = ? AND alert_id = ?",
                    (selected.source_id, alert_id),
                ).fetchone()
            return {
                "alert": augmented(alert, selected),
                "investigation": findings.get(alert_id),
                "case_id": row[0] if row else None,
                "source": selected.summary(),
            }
        alerts, findings, _, _ = current_batch()
        alert = lookup(alerts, alert_id, "Alert")
        with closing(sqlite3.connect(database)) as db:
            row = db.execute(
                "SELECT case_id FROM cases WHERE source_id = 'legacy' AND alert_id = ?",
                (alert_id,),
            ).fetchone()
        return {"alert": alert, "investigation": findings.get(alert_id), "case_id": row[0] if row else None}

    @app.get("/api/alerts/{alert_id}/evidence/{event_id}")
    def alert_evidence(alert_id: str, event_id: str,
                       source: str | None = Query(None, max_length=200),
                       _principal: Principal = Depends(viewer)):
        if catalog is not None:
            alert, data, selected = resolve_catalog_item("alerts", alert_id, source)
            return evidence_response(event_id, augmented(alert, selected), data[2])
        alerts, _, evidence, _ = current_batch()
        return evidence_response(event_id, lookup(alerts, alert_id, "Alert"), evidence)

    @app.post("/api/alerts/{alert_id}/case")
    def open_case(alert_id: str, response: Response,
                  source: str | None = Query(None, max_length=200),
                  _principal: Principal = Depends(analyst)):
        if shadow_path is not None or (feed is not None and feed.shadow_dir):
            raise HTTPException(409, "Shadow alerts are read-only.")
        if catalog is not None:
            alert, data, selected = resolve_catalog_item("alerts", alert_id, source)
            if selected.read_only or selected.kind == "shadow":
                raise HTTPException(409, "Shadow alerts are read-only.")
            findings, evidence = data[1], data[2]
            source_id = selected.source_id
            stored_alert = augmented(alert, selected)
            snapshot = {
                "alert": stored_alert,
                "investigation": findings.get(alert_id),
                "evidence": {event_id: evidence[event_id] for event_id in alert["evidence_ids"]
                             if event_id in evidence},
                "source": selected.summary(),
                "projection": case_projection({"source": selected.summary(), "alert": alert}),
            }
        else:
            alerts, findings, evidence, _ = current_batch()
            alert = lookup(alerts, alert_id, "Alert")
            source_id = "legacy"
            snapshot = {
                "alert": alert,
                "investigation": findings.get(alert_id),
                "evidence": {event_id: evidence[event_id] for event_id in alert["evidence_ids"]
                             if event_id in evidence},
                "projection": case_projection({"alert": alert}),
            }
        with closing(sqlite3.connect(database)) as db, db:
            result = db.execute(
                """INSERT INTO cases(case_id, source_id, alert_id, created_at, snapshot)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(source_id, alert_id) DO NOTHING""",
                (str(uuid4()), source_id, alert_id, datetime.now(timezone.utc).isoformat(),
                 json.dumps(snapshot)),
            )
            row = db.execute(
                "SELECT case_id FROM cases WHERE source_id = ? AND alert_id = ?",
                (source_id, alert_id),
            ).fetchone()
        response.status_code = 201 if result.rowcount else 200
        response.headers["Location"] = f"/api/cases/{row[0]}"
        return {"case_id": row[0]}

    @app.get("/api/cases")
    def list_cases(offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100),
                   source: str | None = Query(None, max_length=200),
                   _principal: Principal = Depends(viewer)):
        source_filter = None
        if catalog is not None and source:
            selected = catalog_source(source)
            if selected.kind == "none" and selected.state == "error":
                raise HTTPException(503, selected.error or "The selected source is unavailable.")
            source_filter = selected.source_id
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN")
            if source_filter:
                total = db.execute(
                    "SELECT count(*) FROM cases WHERE source_id = ?", (source_filter,)
                ).fetchone()[0]
                rows = db.execute(
                    """SELECT case_id, created_at, snapshot FROM cases
                       WHERE source_id = ?
                       ORDER BY created_at DESC, case_id LIMIT ? OFFSET ?""",
                    (source_filter, limit, offset),
                ).fetchall()
            else:
                total = db.execute("SELECT count(*) FROM cases").fetchone()[0]
                rows = db.execute(
                    """SELECT case_id, created_at, snapshot FROM cases
                       ORDER BY created_at DESC, case_id LIMIT ? OFFSET ?""", (limit, offset)
                ).fetchall()
        items = []
        for row in rows:
            case = case_record(row)
            item = {"case_id": case["case_id"], "created_at": case["created_at"], "alert": case["alert"]}
            if "source" in case:
                item["source"] = case["source"]
            items.append(item)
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
        if shadow_path is not None or (feed is not None and feed.shadow_dir):
            raise HTTPException(409, "Shadow mode is read-only.")
        case = get_case(case_id)
        source = case.get("source")
        if isinstance(source, dict) and (
            source.get("read_only") is True or source.get("kind") == "shadow"
            or source.get("lab") == "shadow"
        ):
            raise HTTPException(409, "Shadow mode is read-only.")
        snapshot = jobs.capture()
        job = jobs.start(case_id, snapshot=snapshot)
        if job is None:
            raise HTTPException(409, "A local investigation is already running.")
        tasks.add_task(jobs.run, job["run_id"], case, snapshot=snapshot)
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
        @app.get("/knowledge", include_in_schema=False)
        @app.get("/graph-intelligence", include_in_schema=False)
        @app.get("/llmops", include_in_schema=False)
        @app.get("/serving", include_in_schema=False)
        @app.get("/alerts/{item_id}", include_in_schema=False)
        @app.get("/observations/{item_id}", include_in_schema=False)
        @app.get("/cases/{item_id}", include_in_schema=False)
        @app.get("/llmops/{item_id}", include_in_schema=False)
        def console(item_id: str | None = None):
            return FileResponse(web_dir / "index.html")

    return app
