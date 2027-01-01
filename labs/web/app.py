"""Noxalyt Market: CTF web lab with stable evidence."""

import hmac
import ipaddress
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from db import connect, ensure_files, initialize
from evidence import audit, digest
from security import (
    JWT_AUDIENCE,
    JWT_ISSUER,
    issue_token,
    reset_token,
    verify_token,
)


def load_settings():
    with connect() as conn:
        return conn.execute("SELECT * FROM settings WHERE id=1").fetchone()


try:
    SETTINGS = load_settings()
except Exception:
    initialize()
    SETTINGS = load_settings()

ensure_files()
JWT_PRIVATE_PEM = SETTINGS["jwt_private_pem"]
JWT_PUBLIC_PEM = SETTINGS["jwt_public_pem"]
JWT_KID = SETTINGS["jwt_kid"]

app = Flask(__name__)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=16384,
)
app.secret_key = SETTINGS["flask_secret"]

NO_SESSION_PATHS = {"/healthz", "/api/public-key", "/api/config", "/api/login", "/internal/flag"}
SID_PATTERN = re.compile(r"[A-Za-z0-9_-]{16,128}")
HTML_TAG = re.compile(r"<\s*/?\s*[A-Za-z][^>]*>")
SCRIPT_TAG = re.compile(r"<\s*script\b", re.IGNORECASE)


def target_scope(hostname):
    """Return a bounded network category for a server-side fetch target."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return "invalid"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if host == "localhost" or host.endswith(".localhost"):
            return "loopback"
        if host.endswith((".local", ".internal")):
            return "local_name"
        return "external_name"
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local"
    if address.is_unspecified:
        return "unspecified"
    if address.is_private:
        return "private"
    if address.is_multicast:
        return "multicast"
    if address.is_reserved:
        return "reserved"
    if address.is_global:
        return "external"
    return "reserved"


def get_db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def session_sha():
    return getattr(g, "sid_hash", None)


def ua_sha():
    return digest(request.headers.get("User-Agent", ""))


@app.before_request
def prepare_request():
    g.start = time.perf_counter()
    g.request_id = request.headers.get("X-Request-ID") or secrets.token_hex(16)
    g.user = None
    g.session = None
    g.sid_hash = None
    g.set_sid = None
    g.auth_method = "anonymous"
    g.token_alg = None
    g.token_kid = None
    g.token_role = None
    g.token_sub = None
    g.token_claims = None

    if request.path in NO_SESSION_PATHS:
        return

    db = get_db()
    sid = request.cookies.get("sid")
    source = "cookie"
    query_sid = request.args.get("sid")
    if request.method == "GET" and query_sid and request.path in ("/", "/login"):
        if SID_PATTERN.fullmatch(query_sid):
            sid = query_sid
            source = "query"

    if not sid:
        sid = secrets.token_urlsafe(32)
        source = "cookie"

    sid_hash = digest(sid, 64)
    row = db.execute("SELECT * FROM sessions WHERE sid_hash=%s", (sid_hash,)).fetchone()
    if row is None:
        db.execute(
            "INSERT INTO sessions(sid_hash, csrf, initial_ua_hash, last_ua_hash) "
            "VALUES (%s, %s, %s, %s)",
            (sid_hash, secrets.token_hex(32), ua_sha(), ua_sha()),
        )
        db.commit()
        row = db.execute("SELECT * FROM sessions WHERE sid_hash=%s", (sid_hash,)).fetchone()
        audit("session_created", session_sha256=sid_hash, source=source, user_agent_sha256=ua_sha())
    elif source == "query":
        audit("session_adopted", session_sha256=sid_hash, source="query", user_agent_sha256=ua_sha())

    g.session = row
    g.sid_hash = sid_hash
    g.set_sid = sid if (source == "query" or not request.cookies.get("sid")) else None

    if row["user_id"]:
        user = db.execute(
            "SELECT id, username, role, email FROM users WHERE id=%s", (row["user_id"],)
        ).fetchone()
        g.user = user
        g.auth_method = "session"

    if row["last_ua_hash"] and row["last_ua_hash"] != ua_sha():
        audit(
            "session_user_agent_changed",
            session_sha256=sid_hash,
            previous_user_agent_sha256=row["last_ua_hash"],
            current_user_agent_sha256=ua_sha(),
        )

    db.execute(
        "UPDATE sessions SET last_seen=clock_timestamp(), last_ua_hash=%s WHERE sid_hash=%s",
        (ua_sha(), sid_hash),
    )
    db.commit()
    g.session = db.execute("SELECT * FROM sessions WHERE sid_hash=%s", (sid_hash,)).fetchone()

    if request.method == "POST" and not request.path.startswith("/api/") and g.session:
        token = request.form.get("csrf", "")
        if not hmac.compare_digest(g.session["csrf"].encode(), token.encode()):
            abort(400)


@app.after_request
def finalize_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
    )
    if getattr(g, "set_sid", None):
        response.set_cookie("sid", g.set_sid, httponly=True, samesite="Lax")
    return response


@app.context_processor
def template_context():
    return {
        "csrf": g.session["csrf"] if getattr(g, "session", None) else "",
        "current_user": getattr(g, "user", None),
    }


def role(required=None):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not g.user:
                return redirect(url_for("login"))
            if required and g.user["role"] != required:
                audit("permission_denied", action=request.endpoint, outcome="denied")
                abort(403)
            return fn(*args, **kwargs)

        return wrapped

    return decorate


def api_session_role(required=None):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not g.user:
                abort(401)
            if required and g.user["role"] != required:
                audit("permission_denied", action=request.endpoint, outcome="denied")
                abort(403)
            return fn(*args, **kwargs)

        return wrapped

    return decorate


def jwt_required(required=None):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                audit("jwt_rejected", outcome="missing_token")
                abort(401)
            token = header[7:]
            try:
                token_header, claims = verify_token(token, JWT_PUBLIC_PEM)
            except Exception as error:
                audit("jwt_rejected", outcome=type(error).__name__)
                abort(401)

            g.auth_method = "jwt"
            g.token_alg = token_header.get("alg")
            g.token_kid = token_header.get("kid")
            g.token_role = claims.get("role")
            g.token_sub = claims.get("sub")
            g.token_claims = claims
            g.user = {
                "id": None,
                "username": claims.get("sub"),
                "role": claims.get("role"),
                "email": None,
            }
            audit(
                "jwt_accepted",
                token_alg=g.token_alg,
                token_kid=g.token_kid,
                token_role=g.token_role,
                token_sub=g.token_sub,
                expected_alg="RS256",
                alg_mismatch=g.token_alg != "RS256",
                outcome="accepted",
            )
            if required and claims.get("role") != required:
                audit(
                    "permission_denied",
                    action=request.endpoint,
                    outcome="denied",
                    token_role=claims.get("role"),
                )
                abort(403)
            return fn(*args, **kwargs)

        return wrapped

    return decorate


def fetch_order(order_id):
    return get_db().execute(
        "SELECT id, user_id, status, delivery_note, created_at FROM orders WHERE id=%s",
        (order_id,),
    ).fetchone()


@app.get("/healthz")
def healthz():
    return jsonify(ok=True)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "GET" and g.user:
        return redirect(url_for("store"))
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT id, username, role, email, password_hash FROM users WHERE username=%s",
            (username,),
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            get_db().execute(
                "UPDATE sessions SET user_id=%s WHERE sid_hash=%s", (user["id"], g.sid_hash)
            )
            get_db().commit()
            g.user = {k: user[k] for k in ("id", "username", "role", "email")}
            g.auth_method = "session"
            audit(
                "login_success",
                username=username,
                session_sha256=session_sha(),
                rotated=False,
                auth_method="session",
                outcome="success",
            )
            return redirect(url_for("store"))
        audit(
            "login_failure",
            username=username,
            auth_method="session",
            outcome="invalid_credentials",
        )
        error = "Invalid credentials"
    return render_template("login.html", error=error)


@app.post("/logout")
def logout():
    if getattr(g, "session", None):
        audit("logout", session_sha256=session_sha(), outcome="success")
        get_db().execute("DELETE FROM sessions WHERE sid_hash=%s", (g.sid_hash,))
        get_db().commit()
    response = redirect(url_for("login"))
    response.delete_cookie("sid")
    return response


@app.get("/")
@role()
def store():
    products = get_db().execute("SELECT * FROM products ORDER BY id").fetchall()
    return render_template("store.html", products=products)


@app.get("/search")
@role()
def search():
    query = request.args.get("q", "")
    started = time.perf_counter()
    try:
        rows = get_db().execute(
            "SELECT id, name, description, price_cents FROM products "
            f"WHERE name ILIKE '%{query}%' ORDER BY id"
        ).fetchall()
    except Exception as error:
        get_db().rollback()
        audit(
            "search",
            query_length=len(query),
            query_sha256=digest(query),
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
            row_count=0,
            outcome="error",
            error_class=type(error).__name__,
        )
        raise
    duration = round((time.perf_counter() - started) * 1000, 2)
    audit(
        "search",
        query_length=len(query),
        query_sha256=digest(query),
        duration_ms=duration,
        row_count=len(rows),
        outcome="ok",
    )
    return render_template("search.html", query=query, products=rows)


@app.get("/product/<int:product_id>")
@role()
def product(product_id):
    item = get_db().execute("SELECT * FROM products WHERE id=%s", (product_id,)).fetchone()
    if not item:
        abort(404)
    reviews = get_db().execute(
        "SELECT author, body, created_at FROM reviews WHERE product_id=%s ORDER BY id",
        (product_id,),
    ).fetchall()
    return render_template("product.html", product=item, reviews=reviews)


@app.post("/product/<int:product_id>/review")
@role()
def submit_review(product_id):
    product = get_db().execute("SELECT id FROM products WHERE id=%s", (product_id,)).fetchone()
    if not product:
        abort(404)
    body = request.form.get("body", "").strip()
    if not body or len(body) > 2000:
        return redirect(url_for("product", product_id=product_id))
    get_db().execute(
        "INSERT INTO reviews(product_id, author, body) VALUES (%s, %s, %s)",
        (product_id, g.user["username"], body),
    )
    get_db().commit()
    audit(
        "review_submitted",
        product_id=product_id,
        body_length=len(body),
        body_sha256=digest(body),
        html_markup=bool(HTML_TAG.search(body)),
        script_markup=bool(SCRIPT_TAG.search(body)),
        outcome="stored",
    )
    return redirect(url_for("product", product_id=product_id))


@app.post("/report")
@role()
def report_product():
    try:
        product_id = int(request.form.get("product_id", "1"))
    except ValueError:
        abort(400)
    product = get_db().execute("SELECT id FROM products WHERE id=%s", (product_id,)).fetchone()
    if not product:
        abort(404)
    thread = threading.Thread(target=run_admin_bot, args=(product_id,), daemon=True)
    thread.start()
    audit("xss_report", product_id=product_id, outcome="queued")
    return render_template(
        "result.html",
        outcome="report queued",
        message=f"Report received for product #{product_id}. A moderator will review it.",
        points=None,
    )


def run_admin_bot(product_id):
    base = os.environ.get("BOT_BASE_URL", "http://127.0.0.1:8000")
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"]
            )
            context = browser.new_context()
            page = context.new_page()
            page.goto(base + "/login", wait_until="networkidle")
            page.fill('input[name="username"]', "admin")
            page.fill('input[name="password"]', "admin-lab-only")
            page.click('button[type="submit"]')
            page.wait_for_load_state("networkidle")
            page.goto(base + f"/product/{product_id}", wait_until="networkidle")
            page.wait_for_timeout(1500)
            browser.close()
    except Exception as error:
        audit(
            "xss_report",
            product_id=product_id,
            outcome="bot_error",
            error_class=type(error).__name__,
        )


@app.get("/reviews/admin-record")
@role("admin")
def reviews_admin_record():
    flag = get_db().execute("SELECT value FROM secrets WHERE name='xss_flag'").fetchone()["value"]
    audit("admin_access", section="reviews", outcome="allowed")
    return Response(flag, mimetype="text/plain")


@app.get("/reviews/collect")
def reviews_collect():
    data = request.args.get("d", "")
    if data:
        get_db().execute("INSERT INTO xss_leaks(data) VALUES (%s)", (data[:4096],))
        get_db().commit()
        audit("xss_leak", data_length=len(data), outcome="stored")
    return "", 204


@app.get("/reviews/latest")
def reviews_latest():
    row = get_db().execute(
        "SELECT data FROM xss_leaks ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return Response(row["data"] if row else "", mimetype="text/plain")


@app.get("/orders")
@role()
def orders():
    rows = get_db().execute(
        "SELECT id, status, delivery_note, created_at FROM orders "
        "WHERE user_id=%s ORDER BY id",
        (g.user["id"],),
    ).fetchall()
    return render_template("orders.html", orders=rows)


@app.get("/orders/<int:order_id>")
@role()
def order_detail(order_id):
    order = fetch_order(order_id)
    if not order:
        abort(404)
    audit(
        "object_access",
        object_type="order",
        object_id=order_id,
        owner_id=order["user_id"],
        owner_matches_actor=order["user_id"] == g.user["id"],
        outcome="viewed",
    )
    return render_template("order.html", order=order)


@app.get("/api/orders/<int:order_id>")
@api_session_role("team")
def api_order(order_id):
    order = fetch_order(order_id)
    if not order:
        abort(404)
    audit(
        "object_access",
        object_type="order",
        object_id=order_id,
        owner_id=order["user_id"],
        owner_matches_actor=order["user_id"] == g.user["id"],
        outcome="viewed",
    )
    return jsonify(
        id=order["id"],
        owner_id=order["user_id"],
        status=order["status"],
        delivery_note=order["delivery_note"],
    )


@app.get("/support/notes")
@role("support")
def support_notes():
    db = get_db()
    flag = db.execute("SELECT value FROM secrets WHERE name='support_flag'").fetchone()["value"]
    order_id = db.execute("SELECT value FROM secrets WHERE name='support_order'").fetchone()["value"]
    audit("support_access", section="notes", outcome="viewed")
    return render_template("support.html", flag=flag, order_id=order_id, section="notes")


@app.get("/support/reset-notes")
@role("support")
def support_reset_notes():
    flag = get_db().execute("SELECT value FROM secrets WHERE name='reset_flag'").fetchone()["value"]
    audit("support_access", section="reset", outcome="viewed")
    return render_template("support.html", flag=flag, order_id=None, section="reset")


@app.get("/admin")
@role("admin")
def admin():
    db = get_db()
    stats = {
        "users": db.execute("SELECT count(*) AS n FROM users").fetchone()["n"],
        "orders": db.execute("SELECT count(*) AS n FROM orders").fetchone()["n"],
        "solves": db.execute("SELECT count(*) AS n FROM solves").fetchone()["n"],
    }
    audit("admin_access", section="dashboard", outcome="viewed")
    return render_template("admin.html", stats=stats)


@app.get("/admin/grant")
@role("admin")
def admin_grant():
    team_name = request.args.get("team", "team-a")
    db = get_db()
    team = db.execute(
        "SELECT id, username FROM users WHERE username=%s AND role='team'", (team_name,)
    ).fetchone()
    if not team:
        abort(404)
    db.execute(
        "INSERT INTO grants(team_id, granted_by) VALUES (%s, %s)",
        (team["id"], g.user["id"]),
    )
    db.commit()
    flag = db.execute("SELECT value FROM secrets WHERE name='csrf_flag'").fetchone()["value"]
    audit(
        "csrf_grant",
        target=team["username"],
        state_change=True,
        csrf_token_supplied=bool(request.form.get("csrf")),
        outcome="granted",
    )
    return render_template(
        "result.html",
        outcome="grant issued",
        message=f"Admin grant recorded for {team['username']}. {flag}",
        points=None,
    )


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")
        user = get_db().execute("SELECT id FROM users WHERE username=%s", (username,)).fetchone()
        if user:
            token = reset_token(username)
            expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)
            get_db().execute(
                "INSERT INTO password_resets(token_hash, user_id, expires_at) VALUES (%s, %s, %s) "
                "ON CONFLICT (token_hash) DO UPDATE SET user_id=EXCLUDED.user_id, "
                "expires_at=EXCLUDED.expires_at, used_at=NULL",
                (digest(token, 64), user["id"], expires_at),
            )
            get_db().commit()
            audit(
                "password_reset_requested",
                username=username,
                token_length=len(token),
                expires_at=expires_at.isoformat(),
                user_agent_sha256=ua_sha(),
                outcome="issued",
            )
        else:
            audit(
                "password_reset_requested",
                username=username,
                user_agent_sha256=ua_sha(),
                outcome="unknown_user",
            )
        message = "If the account exists, a reset link has been sent."
    return render_template("forgot_password.html", message=message)


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = digest(token, 64)
    row = get_db().execute(
        "SELECT r.token_hash, r.expires_at, r.used_at, u.username "
        "FROM password_resets r JOIN users u ON u.id=r.user_id "
        "WHERE r.token_hash=%s AND r.used_at IS NULL AND r.expires_at > clock_timestamp()",
        (token_hash,),
    ).fetchone()
    if not row:
        return render_template(
            "reset_password.html", token=token, error="Invalid or expired token"
        ), 400
    if request.method == "POST":
        password = request.form.get("password", "")
        if len(password) < 6:
            return render_template(
                "reset_password.html", token=token, error="Password must be at least 6 characters"
            ), 400
        get_db().execute(
            "UPDATE users SET password_hash=%s WHERE username=%s",
            (generate_password_hash(password, method="pbkdf2:sha256:1000"), row["username"]),
        )
        get_db().execute(
            "UPDATE password_resets SET used_at=clock_timestamp() WHERE token_hash=%s",
            (token_hash,),
        )
        get_db().commit()
        audit(
            "password_reset_used",
            username=row["username"],
            session_sha256=session_sha(),
            user_agent_sha256=ua_sha(),
            outcome="success",
        )
        return redirect(url_for("login"))
    return render_template("reset_password.html", token=token, error=None)


@app.get("/challenges")
@role()
def challenges():
    rows = get_db().execute(
        "SELECT c.*, (s.team_id IS NOT NULL) AS solved FROM challenges c "
        "LEFT JOIN solves s ON s.challenge_id=c.id AND s.team_id=%s ORDER BY c.id",
        (g.user["id"],),
    ).fetchall()
    return render_template("challenges.html", challenges=rows)


@app.post("/flag")
@role("team")
def submit_flag():
    submitted = request.form.get("flag", "").strip()
    challenge = None
    for candidate in get_db().execute("SELECT * FROM challenges ORDER BY id").fetchall():
        if check_password_hash(candidate["flag_hash"], submitted):
            challenge = candidate
            break
    awarded = None
    if challenge:
        awarded = get_db().execute(
            "INSERT INTO solves(team_id, challenge_id) VALUES (%s, %s) "
            "ON CONFLICT DO NOTHING RETURNING team_id",
            (g.user["id"], challenge["id"]),
        ).fetchone()
        get_db().commit()
        outcome = "awarded" if awarded else "already_solved"
        points = challenge["points"] if awarded else 0
    else:
        outcome = "incorrect"
        points = 0
    audit(
        "flag_submission",
        challenge_id=challenge["id"] if challenge else None,
        challenge_slug=challenge["slug"] if challenge else None,
        outcome=outcome,
        points_awarded=points,
    )
    return render_template(
        "result.html",
        outcome=outcome,
        message=f"{challenge['title']}: {points} points" if challenge else "Flag not recognised.",
        points=points,
    )


@app.get("/scoreboard")
@role()
def scoreboard():
    teams = get_db().execute(
        "SELECT u.username, COALESCE(SUM(c.points), 0) AS points, "
        "COUNT(s.challenge_id) AS solved FROM users u "
        "LEFT JOIN solves s ON s.team_id=u.id "
        "LEFT JOIN challenges c ON c.id=s.challenge_id "
        "WHERE u.role='team' GROUP BY u.id, u.username "
        "ORDER BY points DESC, u.username"
    ).fetchall()
    return render_template("scoreboard.html", teams=teams)


@app.get("/api/public-key")
def api_public_key():
    return Response(JWT_PUBLIC_PEM, mimetype="application/x-pem-file")


@app.get("/api/config")
def api_config():
    return jsonify(
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
        kid=JWT_KID,
        public_key_url="/api/public-key",
    )


@app.post("/api/login")
def api_login():
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    password = payload.get("password", "")
    user = get_db().execute(
        "SELECT id, username, role, password_hash FROM users WHERE username=%s", (username,)
    ).fetchone()
    if user and check_password_hash(user["password_hash"], password):
        token = issue_token(JWT_PRIVATE_PEM, JWT_KID, user["username"], user["role"])
        audit("login_success", username=username, auth_method="jwt", outcome="success")
        return jsonify(token=token, token_type="Bearer", expires_in=3600)
    audit("login_failure", username=username, auth_method="jwt", outcome="invalid_credentials")
    return jsonify(error="invalid credentials"), 401


@app.get("/api/me")
@jwt_required()
def api_me():
    return jsonify(claims=g.token_claims)


@app.get("/api/admin/flag")
@jwt_required("admin")
def api_admin_flag():
    flag = get_db().execute("SELECT value FROM secrets WHERE name='admin_flag'").fetchone()["value"]
    audit(
        "admin_access",
        section="api",
        outcome="allowed",
        auth_method="jwt",
        token_alg=g.token_alg,
        token_role=g.token_role,
        token_sub=g.token_sub,
    )
    return jsonify(flag=flag)


@app.get("/api/fetch")
@api_session_role()
def api_fetch():
    target = request.args.get("url", "")
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        abort(400)
    scope = target_scope(parsed.hostname)
    try:
        with urllib.request.urlopen(target, timeout=3) as response:
            body = response.read(4096).decode("utf-8", errors="replace")
            status = response.status
    except Exception:
        audit(
            "fetch_request",
            target_host=parsed.hostname,
            target_scope=scope,
            target_path_sha256=digest(parsed.path),
            status=None,
            outcome="error",
        )
        abort(502)
    audit(
        "fetch_request",
        target_host=parsed.hostname,
        target_scope=scope,
        target_path_sha256=digest(parsed.path),
        status=status,
        outcome="fetched",
    )
    return Response(body, mimetype="text/plain")


@app.get("/internal/flag")
def internal_flag():
    flag = get_db().execute("SELECT value FROM secrets WHERE name='ssrf_flag'").fetchone()["value"]
    audit("internal_flag_view", outcome="served")
    return Response(flag, mimetype="text/plain")


@app.get("/api/file")
@api_session_role()
def api_file():
    name = request.args.get("name", "welcome.txt")
    base = Path("files").resolve()
    path = base / name
    try:
        path_scope = "contained" if path.resolve().is_relative_to(base) else "escaped"
    except OSError:
        path_scope = "escaped"
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        audit(
            "file_access",
            name_sha256=digest(name),
            name_length=len(name),
            path_scope=path_scope,
            outcome="not_found",
        )
        abort(404)
    audit(
        "file_access",
        name_sha256=digest(name),
        name_length=len(name),
        path_scope=path_scope,
        outcome="read",
    )
    return Response(content, mimetype="text/plain")


@app.errorhandler(400)
def bad_request(error):
    if request.path.startswith("/api/"):
        return jsonify(error="bad request"), 400
    return render_template("error.html", code=400, message="Bad request"), 400


@app.errorhandler(401)
def unauthorized(error):
    if request.path.startswith("/api/"):
        return jsonify(error="unauthorized"), 401
    return render_template("error.html", code=401, message="Unauthorized"), 401


@app.errorhandler(403)
def forbidden(error):
    if request.path.startswith("/api/"):
        return jsonify(error="forbidden"), 403
    return render_template("error.html", code=403, message="Forbidden"), 403


@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/api/"):
        return jsonify(error="not found"), 404
    return render_template("error.html", code=404, message="Not found"), 404


@app.errorhandler(500)
def server_error(error):
    if request.path.startswith("/api/"):
        return jsonify(error="internal server error"), 500
    return render_template("error.html", code=500, message="Internal server error"), 500


if __name__ == "__main__":
    initialize()
    app.run(host="0.0.0.0", port=8000, debug=False)
