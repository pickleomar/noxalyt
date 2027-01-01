"""Review bundle loading and multi-lab source discovery.

Legacy single-directory batches keep their original loading contract. The
``SourceCatalog`` discovers prepared SSH, Market web, and ENPCS runs under a
data root and loads only the selected source on demand, so large raw or
unreviewed runs never get parsed eagerly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import logging
from pathlib import Path
from threading import Lock
from typing import Any


class SourceNotFound(LookupError):
    """The requested source id is not present in the catalog."""


class SourceBundleError(ValueError):
    """The selected source exists but its review bundle is malformed."""


def _index_records(path: Path, key: str, required: set[str]) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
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


def _load_bundle_files(
    alerts_path: Path,
    investigations_path: Path | None,
    evidence_path: Path,
    observations_path: Path | None,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]],
           dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    required = {"rule_id", "triggered_at", "username", "host", "source_ip", "evidence_ids"}
    alerts = _index_records(alerts_path, "alert_id", required)
    observations = _index_records(observations_path, "alert_id", required | {
        "summary", "limitation", "risk_score", "alert_threshold", "signals", "disposition",
    }) if observations_path is not None and observations_path.is_file() else {}
    if alerts.keys() & observations.keys():
        raise ValueError("duplicate identity across alerts and observations")
    for row in observations.values():
        if (row["disposition"] != "observation" or type(row["risk_score"]) is not int
                or type(row["alert_threshold"]) is not int
                or not 0 <= row["risk_score"] < row["alert_threshold"]
                or not isinstance(row["signals"], dict)
                or not all(isinstance(row[field], str) for field in ("summary", "limitation"))):
            raise ValueError("invalid observation")
    findings = _index_records(
        investigations_path, "alert_id",
        {"finding", "timeline", "limitations", "status", "evidence_ids",
         "missing_evidence_ids", "unverified_evidence_ids"},
    ) if investigations_path is not None else {}
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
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


def _load_directory_source(directory: Path, source: str):
    return _load_bundle_files(
        directory / f"{source}-alerts.jsonl",
        directory / f"{source}-investigations.jsonl",
        directory / f"{source}-evidence.json",
        directory / f"{source}-observations.jsonl",
    )


def load_batch(directory: Path | str):
    """Load the legacy single-directory SSH/web batch."""
    directory = Path(directory)
    sources = [source for source in ("ssh", "web")
               if (directory / f"{source}-alerts.jsonl").is_file()]
    if not sources:
        raise ValueError("no SSH or web review bundle found")
    alerts, findings, evidence, observations = {}, {}, {}, {}
    for source in sources:
        for merged, batch in zip((alerts, findings, evidence, observations),
                                 _load_directory_source(directory, source)):
            if merged.keys() & batch.keys():
                raise ValueError("duplicate identity across review bundles")
            merged.update(batch)
    return alerts, findings, evidence, observations


def _line_count(path: Path | None) -> int:
    if path is None or not path.is_file():
        return 0
    try:
        with path.open("r", encoding="utf-8") as handle:
            return sum(1 for line in handle if line.strip())
    except OSError:
        return 0


def _safe_report(path: Path | None) -> tuple[str | None, dict[str, Any] | None, int | None]:
    if path is None or not path.is_file():
        return None, None, None
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, None, None
    if not isinstance(report, dict):
        return None, None, None
    adapter = report.get("adapter") if isinstance(report.get("adapter"), str) else None
    events = report.get("event_count") if type(report.get("event_count")) is int else None
    raw_coverage = report.get("coverage")
    coverage = None
    if isinstance(raw_coverage, dict):
        coverage = {}
        if isinstance(raw_coverage.get("status"), str):
            coverage["status"] = raw_coverage["status"]
        for key in ("observed_kinds", "unobserved_session_kinds"):
            value = raw_coverage.get(key)
            if isinstance(value, list) and all(isinstance(item, str) for item in value):
                coverage[key] = list(value)
        for key in ("incomplete_session_events", "candidates_without_network_comparison",
                    "http_status_events", "completed_reset_events", "session_rule_version"):
            value = raw_coverage.get(key)
            if type(value) is int:
                coverage[key] = value
    return adapter, coverage, events


def _web_lab(run_id: str, normalized_events: Path) -> tuple[str, str]:
    if run_id.lower().startswith("enpcs-"):
        return "enpcs", "ENPCS"
    if normalized_events.is_file():
        try:
            with normalized_events.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    first = json.loads(line)
                    if isinstance(first, dict) and first.get("scope") == "enpcs":
                        return "enpcs", "ENPCS"
                    break
        except (OSError, ValueError):
            pass
    return "market-web", "Market web"


@dataclass(frozen=True)
class Source:
    source_id: str
    lab: str
    lab_label: str
    run_id: str
    label: str
    kind: str
    stages: dict[str, bool]
    alert_count: int
    observation_count: int
    event_count: int | None = None
    coverage: dict[str, Any] | None = None
    adapter: str | None = None
    state: str = "ready"
    error: str | None = None
    read_only: bool = False
    paths: dict[str, Path | None] = field(default_factory=dict, repr=False, compare=False)

    @property
    def stage(self) -> str:
        if self.state == "error":
            return "error"
        for stage in ("review", "detection", "normalized", "raw"):
            if self.stages.get(stage):
                return stage
        return "empty"

    def summary(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "lab": self.lab,
            "lab_label": self.lab_label,
            "run_id": self.run_id,
            "label": self.label,
            "kind": self.kind,
            "stage": self.stage,
            "state": self.state,
            "stages": dict(self.stages),
            "alerts": self.alert_count,
            "observations": self.observation_count,
            "events": self.event_count,
            "coverage": dict(self.coverage) if self.coverage else None,
            "adapter": self.adapter,
            "error": self.error,
            "read_only": self.read_only,
        }

    def signature(self) -> tuple:
        parts = []
        for key in ("alerts", "observations", "investigations", "evidence"):
            path = self.paths.get(key)
            if path is not None and path.is_file():
                stat = path.stat()
                parts.append((key, str(path), stat.st_mtime_ns, stat.st_size))
        return tuple(parts)


def _ssh_source(source_id: str, run_id: str, label: str, directory: Path) -> Source | None:
    alerts = directory / "ssh-alerts.jsonl"
    if not alerts.is_file():
        return None
    investigations = directory / "ssh-investigations.jsonl"
    evidence = directory / "ssh-evidence.json"
    observations = directory / "ssh-observations.jsonl"
    return Source(
        source_id=source_id,
        lab="ssh",
        lab_label="SSH",
        run_id=run_id,
        label=label,
        kind="ssh",
        stages={"raw": False, "normalized": True, "detection": True, "review": True},
        event_count=_line_count(directory / "ssh-events.jsonl") if (directory / "ssh-events.jsonl").is_file() else None,
        alert_count=_line_count(alerts),
        observation_count=_line_count(observations),
        state="ready",
        paths={
            "alerts": alerts,
            "observations": observations if observations.is_file() else None,
            "investigations": investigations if investigations.is_file() else None,
            "evidence": evidence,
        },
    )


def _web_source(run_dir: Path) -> Source:
    run_id = run_dir.name
    raw_dir = run_dir / "raw"
    normalized_dir = run_dir / "normalized"
    detection_dir = run_dir / "detection"
    review_dir = run_dir / "review"
    normalized_events = normalized_dir / "web-events.jsonl"
    normalized_evidence = normalized_dir / "web-evidence.json"
    raw_present = (raw_dir / "nginx.jsonl").is_file() or (raw_dir / "application.jsonl").is_file()
    normalized_present = normalized_events.is_file() and normalized_evidence.is_file()
    detection_alerts = detection_dir / "web-alerts.jsonl"
    detection_observations = detection_dir / "web-observations.jsonl"
    detection_present = detection_alerts.is_file()
    review_alerts = review_dir / "web-alerts.jsonl"
    review_investigations = review_dir / "web-investigations.jsonl"
    review_evidence = review_dir / "web-evidence.json"
    review_observations = review_dir / "web-observations.jsonl"
    review_core = (review_alerts, review_investigations, review_evidence)
    review_any = any(path.exists() for path in review_core)
    review_present = all(path.is_file() for path in review_core)
    stages = {
        "raw": raw_present,
        "normalized": normalized_present,
        "detection": detection_present,
        "review": review_present,
    }
    lab, lab_label = _web_lab(run_id, normalized_events)
    detection_report = detection_dir / "web-detection-report.json"
    adapter, coverage, event_count = _safe_report(detection_report if detection_report.is_file() else None)
    source_id = f"{lab}:{run_id}"
    label = f"{lab_label} · {run_id}"
    base = dict(
        source_id=source_id, lab=lab, lab_label=lab_label, run_id=run_id, label=label,
        stages=stages, event_count=event_count, coverage=coverage, adapter=adapter,
    )
    if review_any and not review_present:
        return Source(**base, kind="none", alert_count=0, observation_count=0,
                      state="error", error="The review bundle is incomplete.")
    if review_present:
        return Source(
            **base, kind="review",
            alert_count=_line_count(review_alerts),
            observation_count=_line_count(review_observations),
            state="ready",
            paths={"alerts": review_alerts,
                   "observations": review_observations if review_observations.is_file() else None,
                   "investigations": review_investigations,
                   "evidence": review_evidence},
        )
    if detection_present:
        if not normalized_present:
            return Source(**base, kind="none", alert_count=0, observation_count=0,
                          state="error", error="Detection output has no normalized evidence index.")
        return Source(
            **base, kind="detection",
            alert_count=_line_count(detection_alerts),
            observation_count=_line_count(detection_observations),
            state="ready",
            paths={"alerts": detection_alerts,
                   "observations": detection_observations if detection_observations.is_file() else None,
                   "investigations": None,
                   "evidence": normalized_evidence},
        )
    if normalized_present:
        return Source(**base, kind="none", alert_count=0, observation_count=0,
                      state="unprocessed", paths={})
    if raw_present:
        return Source(**base, kind="none", alert_count=0, observation_count=0,
                      state="unprocessed", paths={})
    return Source(**base, kind="none", alert_count=0, observation_count=0,
                  state="unprocessed", paths={})


def _shadow_source(
    shadow_dir: Path,
    *,
    run_id: str = "",
    tenant: str = "",
    deployment: str = "",
) -> Source | None:
    marker = shadow_dir / ".latest-batch"
    if not marker.is_file():
        return None
    try:
        name = marker.read_text(encoding="utf-8").strip()
        batches = (shadow_dir / "batches").resolve()
        batch = (batches / name).resolve()
        if (not name or not name.startswith("shadow-") or batch.parent != batches
                or batch.name != name):
            return None
        status = json.loads((batch / "shadow-status.json").read_text(encoding="utf-8"))
        if (not isinstance(status, dict) or status.get("mode") != "shadow"
                or status.get("batch") != name):
            return None
    except (OSError, ValueError):
        return None
    alerts = batch / "web-alerts.jsonl"
    investigations = batch / "web-investigations.jsonl"
    evidence = batch / "web-evidence.json"
    observations = batch / "web-observations.jsonl"
    if not alerts.is_file() or not evidence.is_file():
        return None
    status_run = status.get("run_id") if isinstance(status.get("run_id"), str) else ""
    status_tenant = status.get("tenant_id") if isinstance(status.get("tenant_id"), str) else ""
    status_deployment = (
        status.get("deployment_id") if isinstance(status.get("deployment_id"), str) else ""
    )
    run_id = status_run or run_id or "local"
    tenant = status_tenant or tenant
    deployment = status_deployment or deployment
    adapter, coverage, event_count = _safe_report(
        batch / "detection/web-detection-report.json"
    )
    status_adapter = status.get("adapter") if isinstance(status.get("adapter"), str) else None
    adapter = status_adapter or adapter
    status_events = status.get("events")
    if event_count is None and type(status_events) is int and status_events >= 0:
        event_count = status_events
    if adapter == "enpcs" or run_id.lower().startswith("enpcs-"):
        lab, lab_label = "enpcs", "ENPCS"
    else:
        lab, lab_label = "market-web", "Market web"
    scope_suffix = f" · {tenant}/{deployment}" if tenant and deployment else ""
    source_id = (f"shadow:{run_id}:{tenant}:{deployment}"
                 if tenant and deployment else f"shadow:{run_id}")
    return Source(
        source_id=source_id,
        lab=lab,
        lab_label=lab_label,
        run_id=run_id,
        label=f"Shadow · {lab_label} · {run_id}{scope_suffix}",
        kind="shadow",
        stages={"raw": False, "normalized": True, "detection": True, "review": True},
        alert_count=_line_count(alerts),
        observation_count=_line_count(observations),
        event_count=event_count,
        coverage=coverage,
        adapter=adapter,
        state="ready",
        read_only=True,
        paths={
            "alerts": alerts,
            "observations": observations if observations.is_file() else None,
            "investigations": investigations if investigations.is_file() else None,
            "evidence": evidence,
        },
    )


def discover_sources(root: Path | str) -> list[Source]:
    root = Path(root)
    sources: list[Source] = []
    seen: set[str] = set()

    def add(source: Source | None) -> None:
        if source is not None and source.source_id not in seen:
            seen.add(source.source_id)
            sources.append(source)

    sample = _ssh_source("ssh:samples", "samples", "SSH sample", root / "samples/ssh/normalized")
    add(sample)
    ssh_runs = root / "local/ssh/runs"
    if ssh_runs.is_dir():
        for run_dir in sorted(path for path in ssh_runs.iterdir() if path.is_dir()):
            add(_ssh_source(
                f"ssh:{run_dir.name}", run_dir.name, f"SSH · {run_dir.name}",
                run_dir / "normalized",
            ))
    web_runs = root / "local/web/runs"
    if web_runs.is_dir():
        for run_dir in sorted(path for path in web_runs.iterdir()
                              if path.is_dir() and not path.name.startswith(".")):
            add(_web_source(run_dir))
            live_dir = run_dir / "live"
            if live_dir.is_dir():
                for tenant_dir in sorted(
                    path for path in live_dir.iterdir()
                    if path.is_dir() and not path.name.startswith(".")
                ):
                    for deployment_dir in sorted(
                        path for path in tenant_dir.iterdir()
                        if path.is_dir() and not path.name.startswith(".")
                    ):
                        add(_shadow_source(
                            deployment_dir / "shadow",
                            run_id=run_dir.name,
                            tenant=tenant_dir.name,
                            deployment=deployment_dir.name,
                        ))
    configured_shadow = root / "local/web/shadow"
    if configured_shadow.is_dir():
        add(_shadow_source(configured_shadow))
    return sources


class SourceCatalog:
    """Discover multi-lab sources and lazily load selected review bundles."""

    def __init__(self, root: Path | str):
        self.root = Path(root).resolve()
        self._lock = Lock()
        self._cache: dict[str, tuple[tuple, Any, str | None]] = {}

    def discover(self) -> list[Source]:
        return discover_sources(self.root)

    def list_sources(self) -> list[Source]:
        return self.discover()

    def summaries(self) -> list[dict[str, Any]]:
        return [source.summary() for source in self.discover()]

    def get(self, source_id: str) -> Source:
        for source in self.discover():
            if source.source_id == source_id:
                return source
        raise SourceNotFound("Source not found.")

    def load(self, source_id: str) -> tuple[tuple[dict, dict, dict, dict], Source]:
        source = self.get(source_id)
        if source.state == "error":
            raise SourceBundleError(source.error or "The source bundle is unavailable.")
        if source.kind == "none":
            return ({}, {}, {}, {}), source
        with self._lock:
            signature = source.signature()
            cached = self._cache.get(source_id)
            if cached is not None and cached[0] == signature:
                if cached[2] is not None:
                    raise SourceBundleError(cached[2])
                return cached[1], source
            try:
                data = _load_bundle_files(
                    source.paths["alerts"],
                    source.paths.get("investigations"),
                    source.paths["evidence"],
                    source.paths.get("observations"),
                )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                logging.getLogger(__name__).exception("Could not load catalog source %s", source_id)
                message = "The selected source bundle could not be loaded."
                self._cache[source_id] = (signature, None, message)
                raise SourceBundleError(message) from exc
            self._cache[source_id] = (signature, data, None)
            return data, source


def summary_for_single_batch(data: tuple[dict, dict, dict, dict], status: dict[str, Any]) -> dict[str, Any]:
    alerts, _, _, observations = data
    return {
        "source_id": "legacy",
        "lab": "legacy",
        "lab_label": "Configured batch",
        "run_id": "legacy",
        "label": "Configured batch",
        "kind": "legacy",
        "stage": "review",
        "state": "error" if status.get("state") == "error" else "ready",
        "stages": {"raw": False, "normalized": True, "detection": True, "review": True},
        "alerts": len(alerts),
        "observations": len(observations),
        "events": None,
        "coverage": None,
        "adapter": None,
        "error": "The review batch could not be loaded." if status.get("state") == "error" else None,
        "read_only": status.get("mode") == "shadow",
    }
