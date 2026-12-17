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
FLAG_VERSION = "neutral-2026-12-17"

# Internal map: challenge slug -> secret that holds its flag.
FLAG_SECRETS = {
    "time-blind": "catalog_flag",
    "jwt-confusion": "admin_flag",
    "session-fixation": "support_flag",
    "reset-token": "reset_flag",
    "ssrf-internal": "ssrf_flag",
    "path-traversal": "traversal_flag",
    "csrf-grant": "csrf_flag",
    "stored-xss": "xss_flag",
}

FLAGS = {
    "time": "flag{7f4c1a9e2b6d8c03}",
    "idor": "flag{2a8e6c4f9d1b7e50}",
    "jwt": "flag{9c3f7a1e5b8d2f64}",
    "session": "flag{4e8b2d6f1a9c3e75}",
    "reset": "flag{6d1f9a4c7e2b8f53}",
    "ssrf": "flag{1b7e3c9a5d2f8e46}",
    "traversal": "flag{8f2a6c1e4b9d7a30}",
    "csrf": "flag{5c9e1b7f3a6d2c84}",
    "xss": "flag{3a6d9f2c8e1b4f57}",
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
        "Contract 01",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
        150,
        FLAGS["time"],
    ),
    (
        "idor-receipt",
        "Contract 02",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
        100,
        FLAGS["idor"],
    ),
    (
        "jwt-confusion",
        "Contract 03",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
        200,
        FLAGS["jwt"],
    ),
    (
        "session-fixation",
        "Contract 04",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
        150,
        FLAGS["session"],
    ),
    (
        "reset-token",
        "Contract 05",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
        100,
        FLAGS["reset"],
    ),
    (
        "ssrf-internal",
        "Contract 06",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
        150,
        FLAGS["ssrf"],
    ),
    (
        "path-traversal",
        "Contract 07",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
        100,
        FLAGS["traversal"],
    ),
    (
        "csrf-grant",
        "Contract 08",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
        100,
        FLAGS["csrf"],
    ),
    (
        "stored-xss",
        "Contract 09",
        "Contract",
        "Recover the flag associated with this contract.",
        None,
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
        "title=EXCLUDED.title, category=EXCLUDED.category, "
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


def _sync_challenge_metadata(conn):
    for slug, title, category, description, hint, points, _ in CHALLENGES:
        conn.execute(
            "UPDATE challenges SET title=%s, category=%s, description=%s, hint=%s, points=%s "
            "WHERE slug=%s",
            (title, category, description, hint, points, slug),
        )


def _sync_flag_material(conn):
    marker = conn.execute(
        "SELECT value FROM secrets WHERE name='flag_version'"
    ).fetchone()
    if marker and marker["value"] == FLAG_VERSION:
        return
    for slug, _, _, _, _, _, flag in CHALLENGES:
        conn.execute(
            "UPDATE challenges SET flag_hash=%s WHERE slug=%s", (_hash(flag), slug)
        )
        secret = FLAG_SECRETS.get(slug)
        if secret:
            conn.execute(
                "INSERT INTO secrets(name, value) VALUES (%s, %s) "
                "ON CONFLICT (name) DO UPDATE SET value=EXCLUDED.value",
                (secret, flag),
            )
    conn.execute(
        "INSERT INTO secrets(name, value) VALUES ('flag_version', %s) "
        "ON CONFLICT (name) DO UPDATE SET value=EXCLUDED.value",
        (FLAG_VERSION,),
    )
    conn.execute(
        "UPDATE orders SET delivery_note=%s WHERE id=1002",
        (f"Delivered to team-b. Internal note: {FLAGS['idor']}",),
    )
    ensure_files()
    conn.execute("DELETE FROM xss_leaks")
    conn.execute(
        "DELETE FROM reviews WHERE body LIKE '%/xss/%' "
        "OR body LIKE '%admin-flag%' OR body LIKE '%flag{%'"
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
            _sync_challenge_metadata(conn)
            _sync_flag_material(conn)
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
                ("flag_version", FLAG_VERSION),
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
        _sync_challenge_metadata(conn)


if __name__ == "__main__":
    initialize()
    print(f"Initialized web lab schema version {SCHEMA_VERSION} at {datetime.now(timezone.utc).isoformat()}")
