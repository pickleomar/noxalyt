"""Local analyst API for saved SSH alerts and investigations."""

import hashlib
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parents[2]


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


def load_batch(directory):
    alerts = _index(directory / "ssh-alerts.jsonl", "alert_id",
                    {"rule_id", "triggered_at", "username", "host", "source_ip", "evidence_ids"})
    findings = _index(directory / "ssh-investigations.jsonl", "alert_id",
                      {"finding", "timeline", "limitations", "status", "evidence_ids",
                       "missing_evidence_ids", "unverified_evidence_ids"})
    evidence = json.loads((directory / "ssh-evidence.json").read_text(encoding="utf-8"))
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
    for alert in alerts.values():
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
    return alerts, findings, evidence


def _read_record(entry, root):
    for ref in entry.get("raw_refs", []):
        try:
            path = (root / ref["path"]).resolve()
            if not path.is_relative_to(root) or ref["line"] < 1:
                continue
            with path.open(encoding="utf-8") as capture:
                for number, line in enumerate(capture, 1):
                    if number == ref["line"]:
                        record = line.rstrip("\r\n")
                        if hashlib.sha256(record.encode()).hexdigest() == entry["raw_sha256"]:
                            return {"record": record, "raw_ref": ref}
                        break
        except (OSError, ValueError, RuntimeError):
            continue
    raise HTTPException(409, "Original record is missing or has changed.")


def create_app(data_dir=None, database=None, evidence_root=None, web_dir=None):
    data_dir = Path(data_dir or os.environ.get("NOXALYT_DATA_DIR", ROOT / "data/samples/ssh/normalized"))
    database = Path(database or os.environ.get("NOXALYT_CASE_DB", ROOT / "data/local/cases.sqlite3"))
    evidence_root = Path(evidence_root or os.environ.get("NOXALYT_EVIDENCE_ROOT", ROOT)).resolve()
    web_dir = Path(web_dir or ROOT / "apps/web/dist")
    app = FastAPI(title="Noxalyt Analyst Console")

    try:
        alerts, findings, evidence = load_batch(data_dir)
        batch_error = False
    except (OSError, ValueError) as exc:
        import logging
        logging.getLogger(__name__).error("Could not load analyst batch: %s", exc)
        alerts, findings, evidence = {}, {}, {}
        batch_error = True

    database.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            snapshot TEXT NOT NULL
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS cases_created ON cases(created_at DESC, case_id)")

    def get_alert(alert_id):
        if batch_error:
            raise HTTPException(503, "The alert batch could not be loaded. Check the server logs.")
        if alert_id not in alerts:
            raise HTTPException(404, "Alert not found.")
        return alerts[alert_id]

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

    ordered = sorted(alerts.values(), key=lambda a: (a["triggered_at"], a["alert_id"]), reverse=True)

    @app.get("/api/alerts")
    def list_alerts(q: str = Query("", max_length=128), offset: int = Query(0, ge=0),
                    limit: int = Query(25, ge=1, le=100)):
        if batch_error:
            raise HTTPException(503, "The alert batch could not be loaded. Check the server logs.")
        needle = q.strip().casefold()
        matches = [a for a in ordered if any(needle in a[key].casefold()
                                            for key in ("username", "host", "source_ip"))]
        return {"items": matches[offset:offset + limit], "total": len(matches)}

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: str):
        alert = get_alert(alert_id)
        with closing(sqlite3.connect(database)) as db:
            row = db.execute("SELECT case_id FROM cases WHERE alert_id = ?", (alert_id,)).fetchone()
        return {"alert": alert, "investigation": findings.get(alert_id), "case_id": row[0] if row else None}

    @app.get("/api/alerts/{alert_id}/evidence/{event_id}")
    def alert_evidence(alert_id: str, event_id: str):
        return evidence_response(event_id, get_alert(alert_id), evidence)

    @app.post("/api/alerts/{alert_id}/case")
    def open_case(alert_id: str, response: Response):
        alert = get_alert(alert_id)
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
    def list_cases(offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100)):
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
    def case_detail(case_id: str):
        case = get_case(case_id)
        return {key: value for key, value in case.items() if key != "evidence"}

    @app.get("/api/cases/{case_id}/evidence/{event_id}")
    def case_evidence(case_id: str, event_id: str):
        case = get_case(case_id)
        return evidence_response(event_id, case["alert"], case["evidence"])

    if (web_dir / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=web_dir / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        @app.get("/alerts", include_in_schema=False)
        @app.get("/cases", include_in_schema=False)
        @app.get("/alerts/{item_id}", include_in_schema=False)
        @app.get("/cases/{item_id}", include_in_schema=False)
        def console(item_id: str | None = None):
            return FileResponse(web_dir / "index.html")

    return app
