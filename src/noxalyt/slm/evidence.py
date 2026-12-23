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
WEB_AUDIT_OUTCOMES = {
    "accepted", "allowed", "denied", "failed", "fetched", "granted", "invalid_credentials",
    "issued", "not_found", "ok", "queued", "read", "rejected", "served", "stored", "success", "viewed",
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


def _fields(record, web_audit):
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
        return {
            "kind": "http_request", "timestamp": stamp, "request": row.get("request_id"),
            "source": row.get("source_ip"), "network": _network(row.get("source_ip")),
            "status": status if type(status) is int and 100 <= status <= 599 else None,
            "method": row["method"] if isinstance(row.get("method"), str) and row["method"] in METHODS else None,
        }
    kind = row.get("event_type")
    if row.get("service") != "web-app" or not isinstance(kind, str):
        return None
    if kind in WEB_KINDS or (web_audit and kind in WEB_AUDIT_KINDS):
        fields = {
            "kind": WEB_KINDS.get(kind) or WEB_AUDIT_KINDS[kind],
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
            if isinstance(outcome, str) and outcome in WEB_AUDIT_OUTCOMES:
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
        return fields
    return None


def build_packet(evidence_ids, evidence, root, *, web_audit=False):
    """Keep physical locations server-side and mask correlatable identifiers per case."""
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
