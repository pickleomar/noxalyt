"""Database helpers and deterministic seed data for the web lab."""

import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg.rows import dict_row
from werkzeug.security import generate_password_hash

SCHEMA_VERSION = 2

FLAGS = {
    "time": "flag{T1M3_BL1ND}",
    "idor": "flag{0BJ3CT_1D0R}",
    "jwt": "flag{C0NFUS10N}",
    "session": "flag{S3SS10N_F1X}",
    "reset": "flag{R3S3T_T0K3N}",
    "ssrf": "flag{SSRF_1NTR4}",
    "traversal": "flag{P4TH_TR4V3RS4L}",
    "csrf": "flag{CSRF_4DM1N}",
    "xss": "flag{XSS_4DM1N}",
}

ACCOUNTS = [
    ("team-a", "team-a-lab-only", "team", "team-a@lab.invalid"),
    ("team-b", "team-b-lab-only", "team", "team-b@lab.invalid"),
    ("support", "support-lab-only", "support", "support@lab.invalid"),
    ("helpdesk", "helpdesk-lab-only", "support", "helpdesk@lab.invalid"),
    ("admin", "admin-lab-only", "admin", "admin@lab.invalid"),
]

PRODUCTS = [
    (1, "Signal Decoder", "A compact field decoder for noisy transmissions.", 4900),
    (2, "Packet Lantern", "Illuminates the path of every packet on the wire.", 7600),
    (3, "Hash Anchor", "Keeps your digests stable under pressure.", 3200),
    (4, "Null Route", "A tasteful dead end for unwanted traffic.", 1800),
    (5, "Oracle Stone", "Answers questions. Sometimes too honestly.", 12500),
    (6, "Session Seal", "Tamper-evident wrap for stateful conversations.", 5400),
]

CHALLENGES = [
    (
        "time-blind",
        "Time-blind",
        "Injection",
        "The catalog search talks directly to PostgreSQL. Make it wait, then extract the hidden catalog flag.",
        "A conditional pg_sleep() is enough. The search parameter is interpolated into the SQL string.",
        150,
        FLAGS["time"],
    ),
    (
        "idor-receipt",
        "Receipt IDOR",
        "Broken Access Control",
        "Order 1002 belongs to another team. The receipt endpoint only looks at the order ID.",
        "Try /api/orders/1002 while signed in as team-a.",
        100,
        FLAGS["idor"],
    ),
    (
        "jwt-confusion",
        "JWT Confusion",
        "Cryptographic Failures",
        "The API publishes its RSA public key, then trusts it as an HMAC secret too. Become admin.",
        "Forge an HS256 token with role=admin. Issuer and audience are in /api/config.",
        200,
        FLAGS["jwt"],
    ),
    (
        "session-fixation",
        "Fixated Session",
        "Authentication",
        "Sessions are accepted from the query string and are not rotated on login.",
        "Give the support user a session ID you already know, then reuse it after they sign in.",
        150,
        FLAGS["session"],
    ),
    (
        "reset-token",
        "Predictable Reset",
        "Authentication",
        "Password reset tokens are derived from the username and the current UTC date.",
        "Request a reset for helpdesk, compute the token yourself, then use it.",
        100,
        FLAGS["reset"],
    ),
    (
        "ssrf-internal",
        "Internal Fetch",
        "Server-Side Request Forgery",
        "The image fetcher will retrieve any URL the server can reach.",
        "Fetch http://127.0.0.1:8000/internal/flag through /api/fetch.",
        150,
        FLAGS["ssrf"],
    ),
    (
        "path-traversal",
        "Traversal",
        "Broken Access Control",
        "The file viewer joins a user-supplied name to the files directory without normalizing it.",
        "Ask for ../flag.txt through /api/file.",
        100,
        FLAGS["traversal"],
    ),
    (
        "csrf-grant",
        "CSRF Grant",
        "Cross-Site Request Forgery",
        "The admin grant action is a GET with no CSRF token.",
        "While signed in as admin, open /admin/grant?team=team-a.",
        100,
        FLAGS["csrf"],
    ),
    (
        "stored-xss",
        "Stored XSS",
        "Cross-Site Scripting",
        "Product reviews are rendered without escaping. The admin-only flag is at /xss/admin-flag. "
        "Make the admin bot fetch it.",
        "Leave a script review on a product, then report that product to the admin bot.",
        150,
        FLAGS["xss"],
    ),
]


def connect():
    return psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row)


def _keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


def _hash(value):
    return generate_password_hash(value, method="pbkdf2:sha256:1000")


def _many(conn, sql, rows):
    with conn.cursor() as cursor:
        cursor.executemany(sql, rows)


def ensure_files():
    Path("files").mkdir(exist_ok=True)
    Path("files/welcome.txt").write_text(
        "Noxalyt Market file service.\nTry ?name=welcome.txt.\n", encoding="utf-8"
    )
    Path("flag.txt").write_text(FLAGS["traversal"] + "\n", encoding="utf-8")


def _seed_xss_additions(conn):
    challenge = next(item for item in CHALLENGES if item[0] == "stored-xss")
    conn.execute(
        "INSERT INTO secrets(name, value) VALUES ('xss_flag', %s) ON CONFLICT (name) DO NOTHING",
        (FLAGS["xss"],),
    )
    conn.execute(
        "INSERT INTO challenges(slug, title, category, description, hint, points, flag_hash) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (slug) DO UPDATE SET "
        "description=EXCLUDED.description, hint=EXCLUDED.hint, points=EXCLUDED.points",
        (
            challenge[0],
            challenge[1],
            challenge[2],
            challenge[3],
            challenge[4],
            challenge[5],
            _hash(challenge[6]),
        ),
    )
    seed_body = "Sturdy decoder. The field case survived a wet week."
    conn.execute(
        "INSERT INTO reviews(product_id, author, body) "
        "SELECT 1, 'team-b', %s WHERE NOT EXISTS ("
        "SELECT 1 FROM reviews WHERE product_id=1 AND author='team-b' AND body=%s)",
        (seed_body, seed_body),
    )


def initialize():
    ensure_files()
    with connect() as conn:
        has_version_table = conn.execute(
            "SELECT to_regclass('public.schema_version') AS name"
        ).fetchone()["name"]
        if has_version_table is None:
            legacy = conn.execute("SELECT to_regclass('public.users') AS name").fetchone()["name"]
            if legacy:
                raise SystemExit(
                    "Legacy web schema detected. Reset the web-data-v2 volume before starting."
                )
            conn.execute(Path("schema.sql").read_text())
            conn.execute("INSERT INTO schema_version(version) VALUES (%s)", (SCHEMA_VERSION,))
        else:
            conn.execute(Path("schema.sql").read_text())
            version = conn.execute("SELECT version FROM schema_version").fetchone()
            if version is None:
                conn.execute("INSERT INTO schema_version(version) VALUES (%s)", (SCHEMA_VERSION,))
            elif version["version"] != SCHEMA_VERSION:
                raise SystemExit(f"Unsupported web schema version {version['version']}.")

        conn.execute("LOCK TABLE settings IN EXCLUSIVE MODE")
        if conn.execute("SELECT 1 FROM settings").fetchone():
            _seed_xss_additions(conn)
            return

        private_pem, public_pem = _keypair()
        kid = secrets.token_hex(8)
        conn.execute(
            "INSERT INTO settings VALUES (1, %s, %s, %s, %s)",
            (secrets.token_hex(32), kid, private_pem, public_pem),
        )

        for username, password, role, email in ACCOUNTS:
            conn.execute(
                "INSERT INTO users(username, password_hash, role, email) VALUES (%s, %s, %s, %s)",
                (username, _hash(password), role, email),
            )

        _many(
            conn,
            "INSERT INTO products(id, name, description, price_cents) VALUES (%s, %s, %s, %s)",
            PRODUCTS,
        )

        _many(
            conn,
            "INSERT INTO orders(id, user_id, status, delivery_note) VALUES (%s, %s, %s, %s)",
            [
                (1001, 1, "delivered", "Delivered to team-a. Standard packing."),
                (1002, 2, "delivered", f"Delivered to team-b. Internal note: {FLAGS['idor']}"),
                (1003, 3, "processing", "Support spare parts. Handle with care."),
            ],
        )
        _many(
            conn,
            "INSERT INTO order_items(order_id, product_id, quantity) VALUES (%s, %s, %s)",
            [(1001, 1, 1), (1001, 3, 2), (1002, 2, 1), (1003, 4, 4)],
        )
        conn.execute(
            "INSERT INTO reviews(product_id, author, body) VALUES (%s, %s, %s)",
            (1, "team-b", "Sturdy decoder. The field case survived a wet week."),
        )

        _many(
            conn,
            "INSERT INTO secrets(name, value) VALUES (%s, %s)",
            [
                ("catalog_flag", FLAGS["time"]),
                ("admin_flag", FLAGS["jwt"]),
                ("support_flag", FLAGS["session"]),
                ("reset_flag", FLAGS["reset"]),
                ("ssrf_flag", FLAGS["ssrf"]),
                ("traversal_flag", FLAGS["traversal"]),
                ("csrf_flag", FLAGS["csrf"]),
                ("xss_flag", FLAGS["xss"]),
                ("support_order", "1002"),
                ("jwt_kid", kid),
                ("admin_sub", "admin"),
            ],
        )

        _many(
            conn,
            "INSERT INTO challenges(slug, title, category, description, hint, points, flag_hash) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            [
                (slug, title, category, description, hint, points, _hash(flag))
                for slug, title, category, description, hint, points, flag in CHALLENGES
            ],
        )


if __name__ == "__main__":
    initialize()
    print(f"Initialized web lab schema version {SCHEMA_VERSION} at {datetime.now(timezone.utc).isoformat()}")
