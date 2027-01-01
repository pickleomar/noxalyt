"""Deterministic, allow-listed telemetry projection into the observed graph.

The projector consumes normalized SSH and web event records and emits stable
observed entities and relationships with evidence IDs and timestamps. It never
copies raw payloads, bodies, commands, credentials, or tokens into the graph.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from noxalyt.knowledge.graph import (
    InMemoryKnowledgeGraph,
    Neo4jKnowledgeGraph,
    ObservedEntity,
    ObservedRelationship,
    _EVIDENCE_ID_PATTERN,
    _safe_timestamp,
)

_KEY_FRAGMENT = re.compile(r"[^A-Za-z0-9._:-]+")
_SAFE_PROPERTY_TEXT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_ROLE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
_SECTION_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_PROCESS_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_AUTH_METHODS = frozenset({"session", "jwt"})
_TOKEN_ALG_PATTERN = re.compile(r"^(?:none|(?:HS|RS|ES|PS)[0-9]{2,4})$")
_MAX_DNS_ANSWERS = 16


def _entity_key(prefix: str, value: str) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    cleaned = _KEY_FRAGMENT.sub("_", raw)[:96].strip("._:-")
    if not cleaned:
        return None
    key = f"{prefix}:{cleaned}"
    return key if len(key) <= 128 else None


def _event_id(value: Any) -> str | None:
    if not isinstance(value, str) or not _EVIDENCE_ID_PATTERN.fullmatch(value):
        return None
    return value


def _source_ref(event: Mapping[str, Any]) -> str | None:
    raw = event.get("raw_ref")
    if not isinstance(raw, Mapping):
        return None
    path = raw.get("path")
    line = raw.get("line")
    if (
        not isinstance(path, str)
        or not path
        or path.startswith("/")
        or len(path) > 420
        or type(line) is not int
        or line < 1
    ):
        return None
    return f"{path}:{line}"


def _timestamp(value: Any) -> str | None:
    if value is None:
        return None
    try:
        normalized, _ = _safe_timestamp(value, "timestamp")
    except Exception:
        return None
    return normalized


def _safe_property_value(value: Any) -> str | int | bool | None:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and _SAFE_PROPERTY_TEXT.fullmatch(value):
        return value
    return None


@dataclass
class _EntityDraft:
    kind: str
    key: str
    name: str | None = None
    evidence_ids: set[str] = field(default_factory=set)
    source_refs: set[str] = field(default_factory=set)
    timestamps: list[str] = field(default_factory=list)
    properties: dict[str, Any] = field(default_factory=dict)

    def add(
        self,
        evidence_id: str,
        timestamp: str | None,
        source_ref: str | None,
        properties: Mapping[str, Any] | None = None,
    ) -> None:
        self.evidence_ids.add(evidence_id)
        if source_ref:
            self.source_refs.add(source_ref)
        if timestamp:
            self.timestamps.append(timestamp)
        for key, value in (properties or {}).items():
            if len(self.properties) >= 16 and key not in self.properties:
                continue
            checked = _safe_property_value(value)
            if checked is not None:
                self.properties[key] = checked

    def to_observed(self) -> ObservedEntity:
        timestamps = sorted(self.timestamps) if self.timestamps else []
        return ObservedEntity(
            kind=self.kind,
            key=self.key,
            name=self.name,
            evidence_ids=tuple(sorted(self.evidence_ids)),
            first_seen=timestamps[0] if timestamps else None,
            last_seen=timestamps[-1] if timestamps else None,
            properties=dict(self.properties),
            source_refs=tuple(sorted(self.source_refs)),
        )


@dataclass
class _RelationshipDraft:
    source_key: str
    relationship_type: str
    target_key: str
    evidence_ids: set[str] = field(default_factory=set)
    source_refs: set[str] = field(default_factory=set)
    timestamps: list[str] = field(default_factory=list)
    properties: dict[str, Any] = field(default_factory=dict)
    count: int = 0

    def add(
        self,
        evidence_id: str,
        timestamp: str | None,
        source_ref: str | None,
        properties: Mapping[str, Any] | None = None,
    ) -> None:
        self.count += 1
        self.evidence_ids.add(evidence_id)
        if source_ref:
            self.source_refs.add(source_ref)
        if timestamp:
            self.timestamps.append(timestamp)
        for key, value in (properties or {}).items():
            checked = _safe_property_value(value)
            if checked is not None:
                self.properties[key] = checked

    def to_observed(self) -> ObservedRelationship:
        timestamps = sorted(self.timestamps) if self.timestamps else []
        properties = dict(self.properties)
        properties["event_count"] = self.count
        return ObservedRelationship(
            source_key=self.source_key,
            relationship_type=self.relationship_type,
            target_key=self.target_key,
            evidence_ids=tuple(sorted(self.evidence_ids)),
            source_refs=tuple(sorted(self.source_refs)),
            observed_at=timestamps[0] if timestamps else None,
            first_seen=timestamps[0] if timestamps else None,
            last_seen=timestamps[-1] if timestamps else None,
            properties=properties,
        )


class _Projector:
    def __init__(self, case_id: str) -> None:
        self.case_id = case_id
        self.entities: dict[str, _EntityDraft] = {}
        self.relationships: dict[tuple[str, str, str], _RelationshipDraft] = {}

    def entity(
        self,
        kind: str,
        prefix: str,
        value: Any,
        *,
        evidence_id: str,
        timestamp: str | None,
        source_ref: str | None,
        name: str | None = None,
        properties: Mapping[str, Any] | None = None,
    ) -> str | None:
        if not isinstance(value, str):
            return None
        key = _entity_key(prefix, value)
        if key is None:
            return None
        draft = self.entities.get(key)
        if draft is None:
            draft_name = (name if isinstance(name, str) and name.strip() else value.strip())[:200]
            draft = _EntityDraft(kind=kind, key=key, name=draft_name)
            self.entities[key] = draft
        draft.add(evidence_id, timestamp, source_ref, properties)
        return key

    def relationship(
        self,
        source_key: str | None,
        relationship_type: str,
        target_key: str | None,
        *,
        evidence_id: str,
        timestamp: str | None,
        source_ref: str | None,
        properties: Mapping[str, Any] | None = None,
    ) -> None:
        if not source_key or not target_key:
            return
        key = (source_key, relationship_type, target_key)
        draft = self.relationships.get(key)
        if draft is None:
            draft = _RelationshipDraft(
                source_key=source_key,
                relationship_type=relationship_type,
                target_key=target_key,
            )
            self.relationships[key] = draft
        draft.add(evidence_id, timestamp, source_ref, properties)

    def build(self) -> tuple[list[ObservedEntity], list[ObservedRelationship]]:
        return (
            [self.entities[key].to_observed() for key in sorted(self.entities)],
            [self.relationships[key].to_observed() for key in sorted(self.relationships)],
        )


def _safe_domain(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().rstrip(".").lower()
    if not candidate or ".." in candidate or not _DOMAIN_PATTERN.fullmatch(candidate):
        return None
    try:
        from ipaddress import ip_address
        ip_address(candidate)
        return None
    except ValueError:
        return candidate


def _safe_process_name(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().replace("\\", "/").rsplit("/", 1)[-1]
    return candidate if _PROCESS_PATTERN.fullmatch(candidate) else None


def _safe_pid(value: Any) -> int | None:
    if type(value) is int and 0 <= value <= 4_194_304:
        return value
    if isinstance(value, str) and value.isdigit() and len(value) <= 8:
        number = int(value)
        if 0 <= number <= 4_194_304:
            return number
    return None


def _dns_answers(event: Mapping[str, Any]) -> list[str]:
    answers: list[str] = []
    for key in ("resolved_ip", "dns_answer", "answer", "address", "ip"):
        value = event.get(key)
        if isinstance(value, str) and value not in answers:
            answers.append(value)
    for key in ("answers", "resolved_ips", "ips"):
        values = event.get(key)
        if isinstance(values, (list, tuple)):
            for value in values:
                if isinstance(value, str) and value not in answers:
                    answers.append(value)
    return answers[:_MAX_DNS_ANSWERS]


def project_events(
    case_id: str,
    events: Iterable[Mapping[str, Any]],
) -> tuple[list[ObservedEntity], list[ObservedRelationship]]:
    """Project normalized event dictionaries into graph records.

    Every emitted record carries the originating event ID and at most
    normalized identity fields (account, host, source IP, service, event type,
    and outcome). Events without a valid evidence ID are skipped.
    """
    event_list = [event for event in events if isinstance(event, Mapping)]
    source_ip_by_request: dict[str, str] = {}
    for event in event_list:
        if event.get("service") != "web-nginx":
            continue
        request_id = event.get("request_id")
        source_ip = event.get("source_ip")
        if isinstance(request_id, str) and request_id and isinstance(source_ip, str) and source_ip:
            source_ip_by_request.setdefault(request_id, source_ip)

    projector = _Projector(case_id)
    for event in event_list:
        evidence_id = _event_id(event.get("event_id"))
        if evidence_id is None:
            continue
        timestamp = _timestamp(event.get("timestamp"))
        source_ref = _source_ref(event)
        service = event.get("service") if isinstance(event.get("service"), str) else "unknown"
        event_type = event.get("event_type") if isinstance(event.get("event_type"), str) else ""
        outcome = event.get("outcome") if isinstance(event.get("outcome"), str) else ""
        host_value = event.get("host") if isinstance(event.get("host"), str) else service
        actor = event.get("username") or event.get("actor")
        source_ip = event.get("source_ip")
        if (not isinstance(source_ip, str) or not source_ip) and service == "web-app":
            request_id = event.get("request_id")
            if isinstance(request_id, str):
                source_ip = source_ip_by_request.get(request_id)

        host_key = projector.entity(
            "host", "host", host_value,
            evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
        )
        actor_key = projector.entity(
            "account", "account", actor,
            evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
        )
        ip_key = projector.entity(
            "ip", "ip", source_ip,
            evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
        )
        if ip_key and host_key:
            projector.relationship(
                ip_key, "connected_to", host_key,
                evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                properties={"service": service, "event_type": event_type} if event_type else {"service": service},
            )

        if service == "ssh":
            if actor_key and host_key and outcome == "success":
                projector.relationship(
                    actor_key, "authenticated_on", host_key,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    properties={"service": "ssh", "outcome": "success"},
                )
            if ip_key and actor_key and outcome == "success":
                projector.relationship(
                    ip_key, "authenticated_as", actor_key,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    properties={"service": "ssh", "outcome": "success"},
                )
            if outcome == "failed":
                if ip_key and actor_key:
                    projector.relationship(
                        ip_key, "failed_authentication", actor_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": "ssh", "outcome": "failed"},
                    )
                if actor_key and host_key:
                    projector.relationship(
                        actor_key, "failed_authentication", host_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": "ssh", "outcome": "failed"},
                    )
        elif service == "web-app" and event_type in {"login_success", "login_failure"}:
            auth_method = event.get("auth_method")
            auth_properties = (
                {"auth_method": auth_method}
                if isinstance(auth_method, str) and auth_method in _AUTH_METHODS
                else {}
            )
            if event_type == "login_success":
                if actor_key and host_key:
                    projector.relationship(
                        actor_key, "authenticated_on", host_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": "web-app", "event_type": event_type,
                                    "outcome": "success", **auth_properties},
                    )
                if ip_key and actor_key:
                    projector.relationship(
                        ip_key, "authenticated_as", actor_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": "web-app", "event_type": event_type,
                                    "outcome": "success", **auth_properties},
                    )
            else:
                if actor_key and host_key:
                    projector.relationship(
                        actor_key, "failed_authentication", host_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": "web-app", "event_type": event_type,
                                    "outcome": "failed", **auth_properties},
                    )
                if ip_key and actor_key:
                    projector.relationship(
                        ip_key, "failed_authentication", actor_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": "web-app", "event_type": event_type,
                                    "outcome": "failed", **auth_properties},
                    )
        elif service == "web-app" and event_type == "jwt_accepted":
            auth_properties = {"service": "web-app", "event_type": event_type,
                               "auth_method": "jwt", "outcome": "success"}
            if actor_key and host_key:
                projector.relationship(
                    actor_key, "authenticated_on", host_key,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    properties=auth_properties,
                )
            if ip_key and actor_key:
                projector.relationship(
                    ip_key, "authenticated_as", actor_key,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    properties=auth_properties,
                )
        elif service == "web-nginx" and source_ip and host_key:
            # The nginx connection edge is already recorded above; keep the
            # relationship shape event-agnostic and evidence-backed.
            pass

        # Evidence-backed role and privilege metadata. These values come only
        # from normalized identity/authorization fields, never raw token text.
        token_role = event.get("token_role")
        if not isinstance(token_role, str):
            token_role = event.get("role")
        if not isinstance(token_role, str) or not _ROLE_PATTERN.fullmatch(token_role):
            token_role = None
        role_key = None
        if token_role:
            role_property_values: dict[str, Any] = {
                "role": token_role,
                "privileged": token_role.lower() in {"admin", "support"},
            }
            token_alg = event.get("token_alg")
            if isinstance(token_alg, str) and _TOKEN_ALG_PATTERN.fullmatch(token_alg):
                role_property_values["token_alg"] = token_alg
            expected_alg = event.get("expected_alg")
            if isinstance(expected_alg, str) and _TOKEN_ALG_PATTERN.fullmatch(expected_alg):
                role_property_values["expected_alg"] = expected_alg
            alg_mismatch = event.get("alg_mismatch")
            if type(alg_mismatch) is bool:
                role_property_values["alg_mismatch"] = alg_mismatch
            role_key = projector.entity(
                "role", "role", token_role,
                evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                name=token_role,
                properties=role_property_values,
            )
            if actor_key and role_key:
                role_properties: dict[str, Any] = {"service": service}
                if event_type:
                    role_properties["event_type"] = event_type
                auth_method = event.get("auth_method")
                if isinstance(auth_method, str) and auth_method in _AUTH_METHODS:
                    role_properties["auth_method"] = auth_method
                projector.relationship(
                    actor_key, "assigned_role", role_key,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    properties=role_properties,
                )

        section = event.get("section")
        if not isinstance(section, str) or not _SECTION_PATTERN.fullmatch(section):
            section = None
        privilege_value = None
        privilege_properties: dict[str, Any] = {}
        if event_type in {"admin_access", "support_access"}:
            privilege_value = f"{event_type}:{section}" if section else event_type
            privilege_properties = {"event_type": event_type, "privileged": True}
            if section:
                privilege_properties["section"] = section
        elif event_type == "csrf_grant":
            privilege_value = f"csrf_grant:{section}" if section else "csrf_grant"
            privilege_properties = {"event_type": event_type}
            if section:
                privilege_properties["section"] = section
        privilege_key = None
        if privilege_value:
            if outcome and _SAFE_PROPERTY_TEXT.fullmatch(outcome):
                privilege_properties["outcome"] = outcome
            privilege_key = projector.entity(
                "privilege", "privilege", privilege_value,
                evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                name=privilege_value,
                properties=privilege_properties,
            )
            if actor_key and privilege_key:
                access_properties: dict[str, Any] = {"service": service, "event_type": event_type}
                if section:
                    access_properties["section"] = section
                projector.relationship(
                    actor_key, "accessed", privilege_key,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    properties=access_properties,
                )
            if role_key and privilege_key:
                projector.relationship(
                    role_key, "grants", privilege_key,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    properties={"service": service, "event_type": event_type},
                )

        # DNS entities are projected only from explicit resolver telemetry;
        # HTTP fetch targets are never treated as DNS answers.
        is_dns = service in {"dns", "dns-resolver", "resolver"} or event_type in {
            "dns_query", "dns_response", "dns_lookup",
        }
        if is_dns:
            domain_value = None
            for field_name in ("domain", "query_name", "qname", "dns_name", "query", "domain_name"):
                domain_value = _safe_domain(event.get(field_name))
                if domain_value:
                    break
            if domain_value:
                domain_properties: dict[str, Any] = {"service": service}
                if event_type:
                    domain_properties["event_type"] = event_type
                domain_key = projector.entity(
                    "domain", "domain", domain_value,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    name=domain_value, properties=domain_properties,
                )
                if host_key and domain_key:
                    projector.relationship(
                        host_key, "communicated_with", domain_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": service, "event_type": event_type or "dns_query"},
                    )
                for answer in _dns_answers(event):
                    try:
                        from ipaddress import ip_address
                        resolved = str(ip_address(answer))
                    except ValueError:
                        continue
                    answer_key = projector.entity(
                        "ip", "ip", resolved,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    )
                    if domain_key and answer_key:
                        projector.relationship(
                            domain_key, "resolved_to", answer_key,
                            evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                            properties={"service": service, "event_type": event_type or "dns_response"},
                        )

        # Process entities require explicit endpoint/process telemetry.
        is_process = service in {"endpoint", "process", "auditd", "edr"} or event_type in {
            "process_start", "process_exec", "process_created", "process_spawned",
            "process_terminated",
        }
        if is_process:
            process_name = None
            for field_name in ("process_name", "process", "image", "executable", "comm", "exe"):
                process_name = _safe_process_name(event.get(field_name))
                if process_name:
                    break
            if process_name:
                pid = _safe_pid(event.get("process_id"))
                if pid is None:
                    pid = _safe_pid(event.get("pid"))
                process_value = f"{host_value}:{pid}:{process_name}" if pid is not None else f"{host_value}:{process_name}"
                process_properties: dict[str, Any] = {"process_name": process_name, "service": service}
                if pid is not None:
                    process_properties["pid"] = pid
                if event_type:
                    process_properties["event_type"] = event_type
                process_key = projector.entity(
                    "process", "process", process_value,
                    evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                    name=process_name, properties=process_properties,
                )
                if actor_key and process_key:
                    projector.relationship(
                        actor_key, "executed", process_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": service, "event_type": event_type or "process_start"},
                    )
                if process_key and host_key:
                    projector.relationship(
                        process_key, "observed_on", host_key,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        properties={"service": service, "event_type": event_type or "process_start"},
                    )
                parent_name = None
                for field_name in ("parent_process_name", "parent_process", "parent_image",
                                   "parent_comm", "parent_exe"):
                    parent_name = _safe_process_name(event.get(field_name))
                    if parent_name:
                        break
                if parent_name:
                    parent_pid = _safe_pid(event.get("parent_process_id"))
                    if parent_pid is None:
                        parent_pid = _safe_pid(event.get("parent_pid"))
                    parent_value = (f"{host_value}:{parent_pid}:{parent_name}"
                                    if parent_pid is not None else f"{host_value}:{parent_name}")
                    parent_properties: dict[str, Any] = {"process_name": parent_name, "service": service}
                    if parent_pid is not None:
                        parent_properties["pid"] = parent_pid
                    parent_key = projector.entity(
                        "process", "process", parent_value,
                        evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                        name=parent_name, properties=parent_properties,
                    )
                    if parent_key and process_key:
                        projector.relationship(
                            parent_key, "spawned", process_key,
                            evidence_id=evidence_id, timestamp=timestamp, source_ref=source_ref,
                            properties={"service": service, "event_type": event_type or "process_spawn"},
                        )
    return projector.build()


def project_jsonl_files(case_id: str, paths: Iterable[str | Path]) -> tuple[list[ObservedEntity], list[ObservedRelationship]]:
    events: list[Mapping[str, Any]] = []
    for path in paths:
        file_path = Path(path)
        for number, line in enumerate(file_path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{file_path}:{number}: invalid JSON") from exc
            if not isinstance(value, Mapping):
                raise ValueError(f"{file_path}:{number}: event must be an object")
            events.append(value)
    return project_events(case_id, events)


def ingest_projection(
    graph: InMemoryKnowledgeGraph | Neo4jKnowledgeGraph,
    case_id: str,
    entities: list[ObservedEntity],
    relationships: list[ObservedRelationship],
) -> dict[str, int]:
    if not entities:
        raise ValueError("no projectable normalized events were found")
    return graph.ingest_observed(case_id, entities, relationships)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-id", required=True, help="Stable evidence-set/case identifier")
    parser.add_argument("events", nargs="+", type=Path, help="Normalized event JSONL files")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--neo4j-uri", default=os.environ.get("NOXALYT_NEO4J_URI", "bolt://127.0.0.1:17687"))
    parser.add_argument("--neo4j-user", default=os.environ.get("NOXALYT_NEO4J_USER", "neo4j"))
    parser.add_argument("--neo4j-password", default=os.environ.get("NOXALYT_NEO4J_PASSWORD", "noxalyt-local-dev"))
    parser.add_argument("--neo4j-database", default=os.environ.get("NOXALYT_NEO4J_DATABASE", "neo4j"))
    args = parser.parse_args(argv)
    try:
        entities, relationships = project_jsonl_files(args.case_id, args.events)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    summary: dict[str, Any] = {
        "case_id": args.case_id,
        "entities": len(entities),
        "relationships": len(relationships),
        "dry_run": bool(args.dry_run),
    }
    if not args.dry_run:
        if not entities:
            parser.error("no projectable normalized events were found")
        with Neo4jKnowledgeGraph(
            args.neo4j_uri, args.neo4j_user, args.neo4j_password,
            database=args.neo4j_database,
        ) as graph:
            graph.verify_connectivity()
            graph.ensure_schema()
            summary.update(graph.ingest_observed(args.case_id, entities, relationships))
    if args.json:
        print(json.dumps(summary, sort_keys=True))
    else:
        print(
            f"case_id={summary['case_id']} entities={summary['entities']} "
            f"relationships={summary['relationships']} dry_run={summary['dry_run']}"
        )


if __name__ == "__main__":  # pragma: no cover
    main()
