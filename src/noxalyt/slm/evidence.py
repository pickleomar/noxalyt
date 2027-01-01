"""Resolve raw evidence and build an allow-listed, case-local model view."""

from collections import defaultdict
import hashlib
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import re

from noxalyt.detection.time import parse_timestamp
from noxalyt.ingest.ssh import RECORD
from noxalyt.ingest.web import utc_timestamp

MAX_RECORDS = 32
MAX_VIEW_BYTES = 6000
MAX_CANDIDATES = 256
WEB_KINDS = {
    "login_success": "web_login_success",
    "login_failure": "web_login_failure",
    "session_user_agent_changed": "web_client_change",
    "session_created": "web_session_created",
    "permission_denied": "web_access_denied",
}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
SQL_KEYWORDS = {"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "WITH", "SET"}
ITEM_ID = re.compile(r"[a-z][a-z_]{0,31}")
ROUTE = re.compile(r"^/[A-Za-z0-9_.:/<>-]{0,119}$")
TOKEN_ROLE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
TOKEN_ALG = re.compile(r"^(?:none|(?:HS|RS|ES|PS)[0-9]{2,4})$")
SECTION = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
JWT_REJECTION = frozenset({
    "missing_token", "invalid_token", "expired", "expired_token", "token_expired",
    "invalid_credentials", "malformed_token", "bad_token", "rejected",
    "invalid_signature", "signature_invalid", "signature_mismatch", "bad_signature",
    "invalid_algorithm", "algorithm_mismatch", "unsupported_algorithm", "alg_mismatch",
    "invalid_issuer", "invalid_audience", "missing_claim", "missing_required_claim",
    "immature_signature", "decode_error", "jwt_error", "invalid_jwt",
    "InvalidTokenError", "ExpiredSignatureError", "InvalidSignatureError",
    "InvalidAlgorithmError", "InvalidKeyError", "InvalidAudienceError",
    "InvalidIssuerError", "MissingRequiredClaimError", "ImmatureSignatureError",
    "DecodeError", "PyJWTError", "SignatureVerificationError",
})
ADOPTION_SOURCE = {"query", "cookie"}
TARGET_SCOPES = {
    "loopback", "private", "link_local", "reserved", "unspecified", "local_name",
    "external", "external_name", "multicast", "invalid",
}
PATH_SCOPES = {"contained", "escaped"}
WEB_AUDIT_KINDS = {
    "http_application_response": "web_application_response",
    "application_error": "web_application_error",
    "input_validation": "web_input_validation",
    "request_authentication": "web_request_authentication",
    "account_registered": "web_account_registered",
    "client_config_override": "web_client_config_override",
    "store_purchase": "web_store_purchase",
    "inventory_feed": "web_inventory_feed",
    "validation_result": "web_validation_result",
    "architect_lessons_viewed": "web_architect_lessons_viewed",
    "architect_lesson_saved": "web_architect_lesson_saved",
    "sql_statement": "web_sql_statement",
    "file_write": "web_file_write",
    "object_access": "web_object_access",
    "admin_access": "web_privileged_access",
    "support_access": "web_support_access",
    "search": "web_search",
    "jwt_accepted": "web_token_accepted",
    "password_reset_requested": "web_reset_issued",
    "password_reset_used": "web_reset_completed",
    "internal_flag_view": "web_internal_resource_served",
    "fetch_request": "web_server_fetch",
    "file_access": "web_file_read",
    "csrf_grant": "web_permission_change",
    "review_submitted": "web_content_stored",
    "xss_report": "web_moderation_queued",
    "xss_leak": "web_browser_data_received",
}
WEB_AUDIT_KINDS_V2 = {
    **WEB_AUDIT_KINDS,
    "session_adopted": "web_session_adopted",
    "jwt_rejected": "web_token_rejected",
}
WEB_AUDIT_OUTCOMES = {
    "accepted", "allowed", "denied", "failed", "fetched", "granted", "invalid_credentials",
    "issued", "not_found", "ok", "queued", "read", "rejected", "served", "stored", "success", "viewed",
}
WEB_AUDIT_OUTCOMES_V2 = WEB_AUDIT_OUTCOMES | {"error"}
SAFE_EVIDENCE_PROJECTIONS = {"safe-evidence-v1", "safe-evidence-v2"}
WEB_AUDIT_PROJECTIONS = {"web-audit-v1", "web-audit-v2"}
SUPPORTED_PROJECTIONS = SAFE_EVIDENCE_PROJECTIONS | WEB_AUDIT_PROJECTIONS

# Explicit alert anchors/triggers and high-signal semantic events occupy the
# bounded model view before low-signal background records.
EVIDENCE_PRIORITY = {
    "web_client_config_override": 100,
    "web_sql_statement": 100,
    "web_file_write": 100,
    "web_internal_resource_served": 95,
    "web_server_fetch": 90,
    "web_browser_data_received": 90,
    "web_permission_change": 85,
    "web_privileged_access": 85,
    "web_support_access": 85,
    "web_token_rejected": 80,
    "web_token_accepted": 75,
    "web_session_adopted": 75,
    "web_application_error": 70,
    "web_validation_result": 65,
    "web_account_registered": 60,
    "web_reset_completed": 60,
    "web_reset_issued": 55,
    "web_access_denied": 55,
    "web_object_access": 50,
    "web_file_read": 50,
    "web_store_purchase": 45,
    "web_inventory_feed": 45,
    "web_architect_lesson_saved": 45,
    "web_content_stored": 45,
    "web_moderation_queued": 45,
    "web_input_validation": 40,
    "web_request_authentication": 40,
    "web_client_change": 35,
    "web_login_failure": 35,
    "web_login_success": 30,
    "web_architect_lessons_viewed": 35,
    "web_search": 25,
    "web_application_response": 25,
    "web_session_created": 20,
    "http_request": 15,
    "ssh_login_failure": 25,
    "ssh_login_success": 30,
}
PRIVATE_FIELDS = {
    "actor", "session", "request", "source", "network", "previous_client", "current_client",
    "object", "owner", "target_actor",
}


def verified_record(entry, root):
    """Return only a matching raw line from inside the evidence root."""
    root = Path(root).resolve()
    for ref in entry.get("raw_refs", []):
        try:
            path = (root / ref["path"]).resolve()
            line_number = ref["line"]
            if type(line_number) is not int or line_number < 1 or not path.is_relative_to(root):
                continue
            with path.open(encoding="utf-8") as capture:
                for number, line in enumerate(capture, 1):
                    if number != line_number:
                        continue
                    record = line.rstrip("\r\n")
                    if hashlib.sha256(record.encode()).hexdigest() == entry["raw_sha256"]:
                        return {"record": record, "raw_ref": ref}
                    break
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            continue
    return None


def _network(value):
    try:
        address = ip_address(value)
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        return str(ip_network((address, 24 if address.version == 4 else 64), strict=False))
    except ValueError:
        return None


def _route(value):
    if not isinstance(value, str) or ".." in value or "//" in value:
        return None
    return value if ROUTE.fullmatch(value) else None


def _token_role(value):
    return value if isinstance(value, str) and TOKEN_ROLE.fullmatch(value) else None


def _token_alg(value):
    return value if isinstance(value, str) and TOKEN_ALG.fullmatch(value) else None


def _section(value):
    return value if isinstance(value, str) and SECTION.fullmatch(value) else None


def resolve_projection(projection=None, *, web_audit=False):
    """Return (canonical projection, web_audit, version, public projection)."""
    if projection is None or projection == "":
        name = "web-audit-v1" if web_audit else "safe-evidence-v1"
    elif isinstance(projection, str):
        name = projection.strip().lower()
        if name == "default":
            name = "web-audit-v1" if web_audit else "safe-evidence-v1"
    else:
        raise ValueError("unsupported evidence projection")
    if name not in SUPPORTED_PROJECTIONS:
        raise ValueError(f"unsupported evidence projection: {projection}")
    version = 2 if name.endswith("-v2") else 1
    is_web = name.startswith("web-audit") or bool(web_audit) or version == 2
    public = "safe-evidence-v2" if version == 2 else "safe-evidence-v1"
    return name, is_web, version, public


def case_projection(case):
    """Infer the additive projection version from a stored case snapshot."""
    if not isinstance(case, dict):
        return "safe-evidence-v1"
    explicit = case.get("projection")
    if explicit is not None:
        name, _, _, _ = resolve_projection(explicit)
        return name
    source = case.get("source")
    if isinstance(source, dict):
        if source.get("lab") in {"market-web", "enpcs"} or source.get("kind") == "shadow":
            return "web-audit-v2"
    alert = case.get("alert")
    if isinstance(alert, dict):
        adapter = alert.get("adapter")
        rule_id = alert.get("rule_id")
        if adapter in {"market", "canonical", "enpcs"} or (
            isinstance(rule_id, str) and rule_id.startswith("web-")
        ):
            return "web-audit-v2"
    return "safe-evidence-v1"


def case_priority_ids(case):
    if not isinstance(case, dict):
        return []
    priority = []

    def add(value):
        if isinstance(value, str) and value and value not in priority:
            priority.append(value)

    values = case.get("priority_event_ids")
    if isinstance(values, list):
        for value in values:
            add(value)
    alert = case.get("alert")
    if isinstance(alert, dict):
        for key in ("anchor_event_id", "trigger_event_id"):
            add(alert.get(key))
        values = alert.get("priority_event_ids")
        if isinstance(values, list):
            for value in values:
                add(value)
    return priority


def _fields(record, web_audit, version=1):
    ssh = RECORD.match(record)
    if ssh:
        fields = ssh.groupdict()
        return {
            "kind": "ssh_login_success" if fields["result"] == "Accepted" else "ssh_login_failure",
            "timestamp": fields["timestamp"], "actor": fields["username"], "source": fields["source_ip"],
        }
    try:
        row = json.loads(record)
        if not isinstance(row, dict):
            return None
        stamp = utc_timestamp(row.get("timestamp"))
    except (TypeError, ValueError):
        return None
    if row.get("service") == "web-nginx":
        status = row.get("status")
        fields = {
            "kind": "http_request", "timestamp": stamp, "request": row.get("request_id"),
            "source": row.get("source_ip"), "network": _network(row.get("source_ip")),
            "status": status if type(status) is int and 100 <= status <= 599 else None,
            "method": row["method"] if isinstance(row.get("method"), str) and row["method"] in METHODS else None,
        }
        if version >= 2:
            route = _route(row.get("route"))
            if route:
                fields["route"] = route
        return fields
    kind = row.get("event_type")
    if row.get("service") != "web-app" or not isinstance(kind, str):
        return None
    audit_kinds = WEB_AUDIT_KINDS_V2 if version >= 2 else WEB_AUDIT_KINDS
    if kind in WEB_KINDS or (web_audit and kind in audit_kinds):
        fields = {
            "kind": WEB_KINDS.get(kind) or audit_kinds[kind],
            "timestamp": stamp, "actor": row.get("actor") or row.get("username"),
            "session": row.get("session_sha256"), "request": row.get("request_id"),
        }
        auth = row.get("auth_method")
        if auth in ("session", "jwt"):
            fields["auth_method"] = auth
        if kind == "session_user_agent_changed":
            fields.update(previous_client=row.get("previous_user_agent_sha256"),
                          current_client=row.get("current_user_agent_sha256"))
        if web_audit:
            outcome = row.get("outcome")
            if kind == "jwt_rejected":
                if isinstance(outcome, str) and outcome in JWT_REJECTION:
                    fields["outcome"] = outcome
            elif isinstance(outcome, str) and outcome in (
                WEB_AUDIT_OUTCOMES_V2 if version >= 2 else WEB_AUDIT_OUTCOMES
            ):
                fields["outcome"] = outcome
            for name in ("rotated", "alg_mismatch", "prototype_keys", "delayed", "architect_reward"):
                if type(row.get(name)) is bool:
                    fields[name] = row[name]
            for name in (
                "duration_ms", "row_count", "query_length", "name_length", "data_length",
                "status", "key_count", "balance_before", "balance", "cost", "score", "npc_index",
            ):
                value = row.get(name)
                if type(value) in (int, float) and 0 <= value <= 1_000_000:
                    fields[name] = value
            if kind in {"store_purchase", "inventory_feed"}:
                item = row.get("item_id")
                if isinstance(item, str) and ITEM_ID.fullmatch(item):
                    fields["item"] = item
            if kind == "sql_statement":
                statement_type = row.get("statement_type")
                if statement_type in SQL_KEYWORDS:
                    fields["statement_type"] = statement_type
            for source, label in (("object_id", "object"), ("owner_id", "owner")):
                if kind == "object_access" and type(row.get(source)) is int:
                    fields[label] = str(row[source])
            if kind == "csrf_grant":
                fields["target_actor"] = row.get("target")
            if version >= 2:
                method = row.get("method")
                if isinstance(method, str) and method in METHODS:
                    fields["method"] = method
                route = _route(row.get("route"))
                if route:
                    fields["route"] = route
                role = _token_role(row.get("token_role"))
                if role:
                    fields["token_role"] = role
                alg = _token_alg(row.get("token_alg"))
                if alg:
                    fields["token_alg"] = alg
                expected_alg = _token_alg(row.get("expected_alg"))
                if expected_alg:
                    fields["expected_alg"] = expected_alg
                section = _section(row.get("section"))
                if section:
                    fields["section"] = section
                if kind == "session_adopted":
                    adoption_source = row.get("source")
                    if isinstance(adoption_source, str) and adoption_source in ADOPTION_SOURCE:
                        fields["adoption_source"] = adoption_source
                for name in ("owner_matches_actor", "html_markup", "script_markup",
                             "state_change", "csrf_token_supplied"):
                    if type(row.get(name)) is bool:
                        fields[name] = row[name]
                target_scope = row.get("target_scope")
                if isinstance(target_scope, str) and target_scope in TARGET_SCOPES:
                    fields["target_scope"] = target_scope
                path_scope = row.get("path_scope")
                if isinstance(path_scope, str) and path_scope in PATH_SCOPES:
                    fields["path_scope"] = path_scope
        return fields
    return None


def _pseudonymize_events(events):
    aliases = defaultdict(dict)

    def pseudonym(field, value):
        if not isinstance(value, str) or not value:
            return None
        if field == "source":
            try:
                value = str(ip_address(value))
            except ValueError:
                return None
        category = "client" if field.endswith("_client") else "actor" if field == "target_actor" else field
        values = aliases[category]
        return values.setdefault(value, f"{category}-{len(values) + 1}")

    model_events = []
    for event in events:
        safe = {key: pseudonym(key, value) if key in PRIVATE_FIELDS else value
                for key, value in event.items()}
        model_events.append({key: value for key, value in safe.items() if value is not None})
    return model_events


def _build_packet_v1(evidence_ids, evidence, root, *, web_audit):
    """Preserve the immutable legacy projection and its legacy accounting."""
    aliases = defaultdict(dict)

    def pseudonym(field, value):
        if not isinstance(value, str) or not value:
            return None
        if field == "source":
            try:
                value = str(ip_address(value))
            except ValueError:
                return None
        category = "client" if field.endswith("_client") else "actor" if field == "target_actor" else field
        values = aliases[category]
        return values.setdefault(value, f"{category}-{len(values) + 1}")

    evidence_ids = list(dict.fromkeys(evidence_ids))
    events, unavailable = [], []
    for event_id in evidence_ids[:MAX_RECORDS]:
        raw = verified_record(evidence.get(event_id, {}), root)
        fields = _fields(raw["record"], web_audit) if raw else None
        if fields is None:
            unavailable.append(event_id)
            continue
        events.append({"evidence_id": event_id, **fields})
    events.sort(key=lambda event: (parse_timestamp(event["timestamp"]), event["evidence_id"]))
    model_events = []
    private_fields = {
        "actor", "session", "request", "source", "network", "previous_client", "current_client",
        "object", "owner", "target_actor",
    }
    for event in events:
        safe = {key: pseudonym(key, value) if key in private_fields else value
                for key, value in event.items()}
        safe = {key: value for key, value in safe.items() if value is not None}
        if len(json.dumps([*model_events, safe], ensure_ascii=True).encode()) > MAX_VIEW_BYTES:
            unavailable.append(event["evidence_id"])
            continue
        model_events.append(safe)
    return {"events": model_events, "unavailable_evidence_count": len(unavailable) + max(
        0, len(evidence_ids) - MAX_RECORDS)}


def _build_packet_v2(evidence_ids, evidence, root, *, web_audit, max_records,
                     priority_ids=()):
    requested = list(dict.fromkeys(evidence_ids))
    priority = []
    for value in priority_ids or ():
        if isinstance(value, str) and value and value not in priority:
            priority.append(value)
    if not priority and requested:
        # An alert window's first and last cited records commonly anchor the
        # session/pattern and trigger it. Keep both unless explicit anchors exist.
        priority = [requested[-1], requested[0]]
    priority_index = {event_id: index for index, event_id in enumerate(priority)}
    verification_order = [event_id for event_id in requested if event_id in priority_index]
    verification_order.extend(event_id for event_id in requested if event_id not in priority_index)
    considered = verification_order[:MAX_CANDIDATES]
    unexamined = verification_order[MAX_CANDIDATES:]
    original_index = {event_id: index for index, event_id in enumerate(requested)}

    def definitely_unavailable(event_id):
        entry = evidence.get(event_id)
        if not isinstance(entry, dict):
            return True
        refs = entry.get("raw_refs")
        return not isinstance(refs, list) or not refs

    verified, unavailable = [], []
    for event_id in considered:
        entry = evidence.get(event_id)
        raw = verified_record(entry, root) if isinstance(entry, dict) else None
        fields = _fields(raw["record"], web_audit, version=2) if raw else None
        if fields is None:
            unavailable.append(event_id)
            continue
        verified.append({
            "event_id": event_id,
            "fields": fields,
            "timestamp_ns": parse_timestamp(fields["timestamp"]),
            "score": EVIDENCE_PRIORITY.get(fields["kind"], 10),
            "original_index": original_index[event_id],
        })

    def rank(candidate):
        event_id = candidate["event_id"]
        if event_id in priority_index:
            return (0, priority_index[event_id], -candidate["score"],
                    -candidate["timestamp_ns"], candidate["original_index"])
        return (1, -candidate["score"], -candidate["timestamp_ns"], candidate["original_index"])

    selected, omitted = [], []
    for candidate in sorted(verified, key=rank):
        if len(selected) >= max_records:
            omitted.append(candidate["event_id"])
            continue
        trial = sorted(selected + [candidate], key=lambda item: (
            item["timestamp_ns"], item["event_id"]))
        model = _pseudonymize_events([
            {"evidence_id": item["event_id"], **item["fields"]} for item in trial
        ])
        if len(json.dumps(model, ensure_ascii=True).encode()) > MAX_VIEW_BYTES:
            omitted.append(candidate["event_id"])
            continue
        selected.append(candidate)
    final = sorted(selected, key=lambda item: (item["timestamp_ns"], item["event_id"]))
    model = _pseudonymize_events([
        {"evidence_id": item["event_id"], **item["fields"]} for item in final
    ])
    # Missing index entries are definitely unavailable even when they fall
    # beyond the verification cap; only indexed-but-unread citations are
    # reported as omitted rather than unavailable.
    missing_unexamined = [event_id for event_id in unexamined if definitely_unavailable(event_id)]
    return {
        "events": model,
        "unavailable_evidence_count": len(unavailable) + len(missing_unexamined),
        "omitted_evidence_count": len(omitted) + len(unexamined) - len(missing_unexamined),
    }


def build_packet(evidence_ids, evidence, root, *, web_audit=False, projection=None,
                 max_records=None, priority_ids=None, priority_event_ids=None,
                 anchor_ids=None, trigger_ids=None, alert=None):
    """Keep physical locations server-side and mask correlatable identifiers per case.

    Legacy callers receive the unchanged v1 view. Version 2 selects explicit
    alert anchors/triggers and high-signal events within the same record and
    byte budgets, reporting verified-but-omitted records separately from
    unavailable citations.
    """
    if not isinstance(evidence_ids, (list, tuple)):
        raise ValueError("evidence_ids must be a list of strings")
    if not all(isinstance(item, str) and item for item in evidence_ids):
        raise ValueError("evidence_ids must be a list of strings")
    _, is_web, version, _ = resolve_projection(projection, web_audit=web_audit)
    if version == 1:
        if max_records is not None and (type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS):
            raise ValueError("max_records is outside the allowed range")
        return _build_packet_v1(evidence_ids, evidence, root, web_audit=is_web)
    if max_records is None:
        max_records = MAX_RECORDS
    if type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS:
        raise ValueError("max_records is outside the allowed range")
    explicit_priority = []
    for values in (priority_ids, priority_event_ids, anchor_ids, trigger_ids):
        if isinstance(values, (list, tuple)):
            for value in values:
                if isinstance(value, str) and value and value not in explicit_priority:
                    explicit_priority.append(value)
        elif isinstance(values, str) and values and values not in explicit_priority:
            explicit_priority.append(values)
    if isinstance(alert, dict):
        for key in ("anchor_event_id", "trigger_event_id"):
            value = alert.get(key)
            if isinstance(value, str) and value and value not in explicit_priority:
                explicit_priority.append(value)
        values = alert.get("priority_event_ids")
        if isinstance(values, list):
            for value in values:
                if isinstance(value, str) and value and value not in explicit_priority:
                    explicit_priority.append(value)
    return _build_packet_v2(
        evidence_ids, evidence, root, web_audit=is_web, max_records=max_records,
        priority_ids=explicit_priority,
    )


def build_case_packet(case, root, *, max_records=MAX_RECORDS):
    """Build the live packet using the case snapshot's projection metadata."""
    if not isinstance(case, dict):
        raise ValueError("case must be an object")
    alert = case.get("alert")
    if not isinstance(alert, dict):
        raise ValueError("case alert must be an object")
    evidence_ids = alert.get("evidence_ids")
    if not isinstance(evidence_ids, list):
        raise ValueError("case alert evidence_ids must be a list")
    evidence = case.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}
    projection = case_projection(case)
    return build_packet(
        evidence_ids, evidence, root, projection=projection,
        max_records=max_records, priority_ids=case_priority_ids(case), alert=alert,
    )
