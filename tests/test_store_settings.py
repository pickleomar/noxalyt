import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from noxalyt.state.store import _MIGRATIONS, SCHEMA_VERSION, SqliteStateStore


class StoreSettingsMigrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.db = self.root / "cases.sqlite3"

    def test_settings_round_trip_and_delete(self):
        store = SqliteStateStore(self.db)
        self.assertIsNone(store.get_setting("serving.active_profile"))
        store.set_setting("serving.active_profile", "profile-a")
        self.assertEqual(store.get_setting("serving.active_profile"), "profile-a")
        store.set_setting("serving.active_profile", {"nested": ["value", 1]})
        self.assertEqual(store.get_setting("serving.active_profile"), {"nested": ["value", 1]})
        store.delete_setting("serving.active_profile")
        self.assertIsNone(store.get_setting("serving.active_profile"))
        store.delete_setting("serving.active_profile")
        for key in ("", "   ", None):
            with self.assertRaises(ValueError):
                store.get_setting(key)
            with self.assertRaises(ValueError):
                store.set_setting(key, "value")
            with self.assertRaises(ValueError):
                store.delete_setting(key)

    def test_cases_are_scoped_by_source_and_alert(self):
        store = SqliteStateStore(self.db)
        with sqlite3.connect(self.db) as db:
            db.execute(
                "INSERT INTO cases(case_id, source_id, alert_id, created_at, snapshot) "
                "VALUES ('case-1', 'market-web:a', 'alt-1', 't1', '{}')"
            )
            db.execute(
                "INSERT INTO cases(case_id, source_id, alert_id, created_at, snapshot) "
                "VALUES ('case-2', 'ssh:b', 'alt-1', 't2', '{}')"
            )
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    "INSERT INTO cases(case_id, source_id, alert_id, created_at, snapshot) "
                    "VALUES ('case-3', 'market-web:a', 'alt-1', 't3', '{}')"
                )
        with sqlite3.connect(self.db) as db:
            rows = db.execute(
                "SELECT case_id, source_id FROM cases ORDER BY case_id"
            ).fetchall()
        self.assertEqual(rows, [("case-1", "market-web:a"), ("case-2", "ssh:b")])

    def test_migration_5_preserves_legacy_cases_and_adds_settings(self):
        with sqlite3.connect(self.db) as db:
            db.execute(
                "CREATE TABLE schema_migrations ("
                "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            for version, statements in _MIGRATIONS:
                if version >= 5:
                    break
                for statement in statements:
                    db.execute(statement)
                db.execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES (?, 't')",
                    (version,),
                )
            db.execute(
                "INSERT INTO cases(case_id, alert_id, created_at, snapshot) "
                "VALUES ('legacy-case', 'alt-old', 't0', ?)",
                (json.dumps({"alert": {"alert_id": "alt-old"}}),),
            )
        store = SqliteStateStore(self.db)
        self.assertEqual(SCHEMA_VERSION, 5)
        self.assertEqual(store.schema_versions(), [1, 2, 3, 4, 5])
        case = store.get_case("legacy-case")
        self.assertEqual(case["alert"]["alert_id"], "alt-old")
        with sqlite3.connect(self.db) as db:
            row = db.execute(
                "SELECT source_id FROM cases WHERE case_id = 'legacy-case'"
            ).fetchone()
            self.assertEqual(row[0], "legacy")
            db.execute(
                "INSERT INTO cases(case_id, source_id, alert_id, created_at, snapshot) "
                "VALUES ('saved-case', 'market-web:run', 'alt-old', 't1', '{}')"
            )
            tables = {item[0] for item in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
        self.assertIn("app_settings", tables)
        store.set_setting("example", [1, 2, 3])
        self.assertEqual(store.get_setting("example"), [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
