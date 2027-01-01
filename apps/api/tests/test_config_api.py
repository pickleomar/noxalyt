import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apps.api import __main__ as launcher
from apps.api.config import env_path, load_env_file, parse_env_file, resolve_root_path


class ConfigParsingTests(unittest.TestCase):
    def test_parse_env_file_supports_comments_quotes_and_export(self):
        parsed = parse_env_file("\n".join([
            "# comment",
            "",
            "PLAIN=value",
            "export EXPORTED=exported value",
            "SINGLE='single # value' # trailing comment",
            'DOUBLE="line1\\nline2" # trailing comment',
            "INLINE=value # comment",
            "EMPTY=",
            "WITH_HASH=abc#def",
        ]))
        self.assertEqual(parsed, {
            "PLAIN": "value",
            "EXPORTED": "exported value",
            "SINGLE": "single # value",
            "DOUBLE": "line1\nline2",
            "INLINE": "value",
            "EMPTY": "",
            "WITH_HASH": "abc#def",
        })

    def test_parse_env_file_reports_invalid_lines_without_content(self):
        with self.assertRaisesRegex(ValueError, r"\.env:2: expected KEY=VALUE"):
            parse_env_file("OK=1\nMISSING_EQUALS\n")
        with self.assertRaisesRegex(ValueError, r"\.env:1: invalid variable name"):
            parse_env_file("1BAD=value\n")
        with self.assertRaisesRegex(ValueError, r"\.env:1: unterminated quoted value"):
            parse_env_file('BROKEN="value\n')
        with self.assertRaisesRegex(ValueError, r"\.env:1: unexpected trailing characters"):
            parse_env_file('BROKEN="value" trailing\n')

    def test_load_env_file_does_not_override_existing_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".env"
            path.write_text("EXISTING=from-file\nNEW=from-file\n", encoding="utf-8")
            environ = {"EXISTING": "from-shell"}
            applied = load_env_file(path, environ=environ)
            self.assertEqual(applied, {"NEW": "from-file"})
            self.assertEqual(environ, {"EXISTING": "from-shell", "NEW": "from-file"})
            self.assertEqual(load_env_file(Path(temporary) / "missing.env",
                                           environ=environ), {})

    def test_path_resolution_uses_repository_root_for_relative_values(self):
        root = Path("/tmp/example-root")
        self.assertEqual(resolve_root_path("data", "ignored", root=root),
                         root / "data")
        self.assertEqual(resolve_root_path("/absolute/path", "ignored", root=root),
                         Path("/absolute/path"))
        self.assertEqual(resolve_root_path("", "data/default", root=root),
                         root / "data/default")
        with patch.dict(os.environ, {"TEST_PATH": "relative/dir"}, clear=False):
            self.assertEqual(env_path("TEST_PATH", "ignored", root=root),
                             (root / "relative/dir").resolve())


class LauncherValidationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.web = self.root / "web"
        self.web.mkdir()
        (self.web / "index.html").write_text("<html></html>", encoding="utf-8")

    def run_main(self, args, environ):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(launcher, "load_env_file", return_value={}), \
                patch.dict(os.environ, environ, clear=False), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = launcher.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_check_reports_actionable_errors(self):
        base = {
            "NOXALYT_HOST": "127.0.0.1",
            "NOXALYT_PORT": "8001",
            "NOXALYT_LOG_LEVEL": "info",
            "NOXALYT_WEB_DIR": str(self.web),
        }
        code, _, err = self.run_main(["--check"], {**base, "NOXALYT_PORT": "not-a-port"})
        self.assertEqual(code, 2)
        self.assertIn("NOXALYT_PORT", err)
        code, _, err = self.run_main(["--check"], {**base, "NOXALYT_PORT": "70000"})
        self.assertEqual(code, 2)
        self.assertIn("NOXALYT_PORT", err)
        code, _, err = self.run_main(["--check"], {**base, "NOXALYT_LOG_LEVEL": "loud"})
        self.assertEqual(code, 2)
        self.assertIn("NOXALYT_LOG_LEVEL", err)
        code, _, err = self.run_main(
            ["--check"], {**base, "NOXALYT_WEB_DIR": str(self.root / "missing")})
        self.assertEqual(code, 2)
        self.assertIn("frontend", err)

    def test_check_uses_app_and_reports_active_profile(self):
        class Manager:
            def current(self):
                return type("Snapshot", (), {"profile_id": "fake"})()

        class App:
            state = type("State", (), {"serving_manager": Manager()})()

        base = {
            "NOXALYT_HOST": "127.0.0.1",
            "NOXALYT_PORT": "8123",
            "NOXALYT_LOG_LEVEL": "debug",
            "NOXALYT_WEB_DIR": str(self.web),
        }
        with patch("apps.api.main.create_app", return_value=App()) as create:
            code, out, err = self.run_main(["--check"], base)
        self.assertEqual(code, 0, err)
        self.assertIn("Noxalyt configuration OK.", out)
        self.assertIn("Active inference profile: fake", out)
        self.assertIn("http://127.0.0.1:8123", out)
        create.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
