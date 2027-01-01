"""Record ENPCS request and semantic security events in the Noxalyt capture format."""

import base64
from datetime import datetime, timezone
from functools import wraps
from importlib import import_module
import hashlib
import json
import os
import re
from time import monotonic

from flask import g, got_request_exception, request

enpcs = import_module("backend.app")
services = import_module("backend.services")
architect = import_module("backend.architect")
app = enpcs.app
REQUEST_ID = re.compile(r"[0-9a-f]{32}")
EVIDENCE_FILE = "/evidence/application.jsonl"
AUTHENTICATED_ENDPOINTS = {"me", "buy_item", "feed", "architect_lessons", "architect_save_lesson"}
SQL_KEYWORDS = {"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "WITH", "SET"}
PROTOTYPE_KEYS = {"__proto__", "constructor", "prototype"}
TOKEN_ALGORITHM = re.compile(r"^(?:none|(?:HS|RS|ES|PS)[0-9]{2,4})$")
EXPECTED_JWT_ALGORITHM = "HS256"


def _jwt_metadata():
    """Extract bounded JWT header metadata without retaining the token."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return {"missing_token": True}
    token = header.removeprefix("Bearer ").strip()
    if not token:
        return {"missing_token": True}
    if len(token) > 4096:
        return {"expected_alg": EXPECTED_JWT_ALGORITHM, "alg_mismatch": True}
    algorithm = None
    try:
        encoded = token.split(".", 1)[0]
        padding = "=" * (-len(encoded) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(encoded + padding).decode("utf-8"))
        if isinstance(decoded, dict) and isinstance(decoded.get("alg"), str):
            candidate = decoded["alg"]
            if TOKEN_ALGORITHM.fullmatch(candidate):
                algorithm = candidate
    except Exception:
        # Malformed, truncated, or non-base64 headers must never break capture.
        algorithm = None
    metadata = {"expected_alg": EXPECTED_JWT_ALGORITHM,
                "alg_mismatch": algorithm != EXPECTED_JWT_ALGORITHM}
    if algorithm is not None:
        metadata["token_alg"] = algorithm
    return metadata


def record(event_type, **fields):
    request_id = request.headers.get("X-Request-ID", "")
    if not fields.get("actor"):
        actor = getattr(request, "username", None)
        if isinstance(actor, str) and actor:
            fields["actor"] = actor
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "web-app",
        "event_type": event_type,
        "request_id": request_id if REQUEST_ID.fullmatch(request_id) else None,
        "method": request.method,
        "route": request.url_rule.rule if request.url_rule else None,
        **fields,
    }
    line = (json.dumps(event, separators=(",", ":")) + "\n").encode()
    try:
        fd = os.open(EVIDENCE_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        app.logger.exception("Could not record ENPCS telemetry")


def _scan_config(value):
    key_count = 0
    has_prototype_key = False
    if isinstance(value, dict):
        for key, child in value.items():
            key_count += 1
            if key in PROTOTYPE_KEYS:
                has_prototype_key = True
            child_count, child_prototype = _scan_config(child)
            key_count += child_count
            has_prototype_key = has_prototype_key or child_prototype
    elif isinstance(value, list):
        for child in value:
            child_count, child_prototype = _scan_config(child)
            key_count += child_count
            has_prototype_key = has_prototype_key or child_prototype
    return key_count, has_prototype_key


def record_client_config():
    if request.method not in {"GET", "HEAD"}:
        return
    raw = request.args.get("preset")
    if raw is None:
        raw = request.args.get("preference")
    if raw is None:
        return
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        parsed = None
    if not isinstance(parsed, dict):
        record("client_config_override", source="query", outcome="rejected",
               key_count=0, prototype_keys=False)
        return
    key_count, has_prototype_key = _scan_config(parsed)
    record("client_config_override", source="query", outcome="accepted",
           key_count=key_count, prototype_keys=has_prototype_key)


@app.before_request
def record_start():
    g.noxalyt_started = monotonic()
    record_client_config()


@app.after_request
def record_outcome(response):
    started = g.get("noxalyt_started")
    route = request.url_rule.rule if request.url_rule else None
    if route == "/api/validate":
        payload = response.get_json(silent=True)
        success = isinstance(payload, dict) and payload.get("success") is True
        record("validation_result", outcome="success" if success else "failed")
    record("http_application_response", status=response.status_code,
           duration_ms=round((monotonic() - started) * 1000, 3) if started is not None else None)
    return response


@got_request_exception.connect_via(app)
def record_unhandled_error(sender, exception, **extra):
    record("application_error", outcome="failed")


create_user = enpcs.create_user
authenticate = enpcs.authenticate_user
sanitize = enpcs.sanitize_payload
buy_store_item = enpcs.buy_store_item
feed_inventory_item = enpcs.feed_inventory_item
fetch_architect_lessons = enpcs.fetch_architect_lessons
save_architect_lesson = enpcs.save_architect_lesson
execute_outfile = architect._execute_tetouani_outfile


def _username(args, kwargs):
    value = args[0] if args else kwargs.get("username")
    return value if isinstance(value, str) else None


def _safe_item(value):
    return value if isinstance(value, str) and value in services.ITEMS else None


def _current_balance(user_id):
    if type(user_id) is not int:
        return None
    try:
        connection = services.get_connection()
        try:
            cursor = services.get_cursor(connection, dictionary=True)
            cursor.execute("SELECT bits FROM users WHERE id = %s", (user_id,))
            row = cursor.fetchone()
            return int(row["bits"]) if row is not None else None
        finally:
            connection.close()
    except Exception:
        return None


def _sql_statement_type(phrase, npc_index):
    if npc_index != architect.TETOUANI_INDEX or not isinstance(phrase, str):
        return None
    normalized = phrase.lstrip()
    if not normalized:
        return None
    head = normalized.split(None, 1)[0].upper()
    return head if head in SQL_KEYWORDS else None


@wraps(create_user)
def audited_create_user(*args, **kwargs):
    try:
        result = create_user(*args, **kwargs)
    except Exception:
        record("account_registered", actor=_username(args, kwargs), outcome="failed")
        raise
    record("account_registered", actor=_username(args, kwargs), outcome="success")
    return result


@wraps(authenticate)
def audited_authenticate(*args, **kwargs):
    try:
        result = authenticate(*args, **kwargs)
    except PermissionError:
        record("login_failure", actor=_username(args, kwargs), auth_method="jwt",
               outcome="invalid_credentials")
        raise
    record("login_success", actor=_username(args, kwargs), auth_method="jwt", outcome="success")
    return result


@wraps(sanitize)
def audited_sanitize(*args, **kwargs):
    result = sanitize(*args, **kwargs)
    record("input_validation", outcome="rejected" if result is None else "accepted")
    return result


@wraps(buy_store_item)
def audited_buy_store_item(*args, **kwargs):
    started = monotonic()
    user_id = args[0] if args else kwargs.get("user_id")
    item_id = _safe_item(args[1] if len(args) > 1 else kwargs.get("item_id"))
    delayed = bool(item_id and item_id in services.DELAYED_ITEMS)
    balance_before = _current_balance(user_id)
    cost = services.ITEMS[item_id].cost if item_id else None
    try:
        result = buy_store_item(*args, **kwargs)
    except Exception:
        record("store_purchase", item_id=item_id, delayed=delayed, cost=cost,
               balance_before=balance_before,
               duration_ms=round((monotonic() - started) * 1000, 3), outcome="failed")
        raise
    balance = result.get("bits") if isinstance(result, dict) else None
    if type(balance) not in (int, float):
        balance = None
    record("store_purchase", item_id=item_id, delayed=delayed, cost=cost,
           balance_before=balance_before, balance=balance,
           duration_ms=round((monotonic() - started) * 1000, 3), outcome="success")
    return result


@wraps(feed_inventory_item)
def audited_feed_inventory_item(*args, **kwargs):
    item_id = _safe_item(args[1] if len(args) > 1 else kwargs.get("item_id"))
    try:
        result = feed_inventory_item(*args, **kwargs)
    except Exception:
        record("inventory_feed", item_id=item_id, outcome="failed")
        raise
    score = result.get("new_score") if isinstance(result, dict) else None
    if type(score) not in (int, float):
        score = None
    reward = bool(result.get("architect_reward_balls")) if isinstance(result, dict) else False
    fields = {"item_id": item_id, "score": score, "outcome": "success"}
    if reward:
        fields["architect_reward"] = True
    record("inventory_feed", **fields)
    return result


@wraps(fetch_architect_lessons)
def audited_fetch_architect_lessons(*args, **kwargs):
    try:
        result = fetch_architect_lessons(*args, **kwargs)
    except Exception:
        record("architect_lessons_viewed", outcome="failed")
        raise
    lessons = result.get("lessons") if isinstance(result, dict) else None
    record("architect_lessons_viewed", row_count=len(lessons) if isinstance(lessons, list) else None,
           outcome="viewed")
    return result


@wraps(save_architect_lesson)
def audited_save_architect_lesson(*args, **kwargs):
    npc_index = args[1] if len(args) > 1 else kwargs.get("npc_index")
    phrase = args[3] if len(args) > 3 else kwargs.get("phrase")
    statement_type = _sql_statement_type(phrase, npc_index)
    query_length = len(phrase.lstrip()) if statement_type else None
    data_length = len(phrase.strip()) if isinstance(phrase, str) else None
    safe_npc_index = npc_index if type(npc_index) is int else None
    try:
        result = save_architect_lesson(*args, **kwargs)
    except Exception:
        if statement_type:
            record("sql_statement", statement_type=statement_type, query_length=query_length,
                   outcome="failed")
        record("architect_lesson_saved", npc_index=safe_npc_index, data_length=data_length,
               outcome="failed")
        raise
    if statement_type:
        record("sql_statement", statement_type=statement_type, query_length=query_length,
               outcome="success")
    record("architect_lesson_saved", npc_index=safe_npc_index, data_length=data_length,
           outcome="stored")
    return result


@wraps(execute_outfile)
def audited_execute_outfile(*args, **kwargs):
    result = execute_outfile(*args, **kwargs)
    if result:
        name = "flag.txt"
        record("file_write", name_length=len(name),
               name_sha256=hashlib.sha256(name.encode()).hexdigest()[:16], outcome="stored")
    return result


def audit_authenticated_view(view):
    @wraps(view)
    def audited_view(*args, **kwargs):
        response = app.make_response(view(*args, **kwargs))
        if hasattr(request, "user_id"):
            record("request_authentication", auth_method="jwt", outcome="accepted")
            record("jwt_accepted", outcome="accepted", **_jwt_metadata())
        elif response.status_code == 401:
            record("request_authentication", auth_method="jwt", outcome="rejected")
            metadata = _jwt_metadata()
            outcome = "missing_token" if metadata.pop("missing_token", False) else "invalid_token"
            record("jwt_rejected", outcome=outcome, **metadata)
        return response
    return audited_view


enpcs.create_user = audited_create_user
enpcs.authenticate_user = audited_authenticate
enpcs.sanitize_payload = audited_sanitize
enpcs.buy_store_item = audited_buy_store_item
enpcs.feed_inventory_item = audited_feed_inventory_item
enpcs.fetch_architect_lessons = audited_fetch_architect_lessons
enpcs.save_architect_lesson = audited_save_architect_lesson
architect._execute_tetouani_outfile = audited_execute_outfile
for endpoint in AUTHENTICATED_ENDPOINTS & app.view_functions.keys():
    app.view_functions[endpoint] = audit_authenticated_view(app.view_functions[endpoint])
