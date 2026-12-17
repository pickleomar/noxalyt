"""Tests for the SSH success-after-failures detection rule.

Run from the repository root:
    python -m unittest discover -s tests
"""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.detection.ssh_bruteforce import (  # noqa: E402
    RULE_ID,
    detect,
    parse_timestamp,
    read_events,
)

SAMPLE_EVENTS = ROOT / "data/samples/ssh/normalized/ssh-events.jsonl"
EXPECTED_ALERT = ROOT / "experiments" / "cases" / "ssh-login-sequence" / "expected-alert.json"


def event(n, seconds, outcome, username="reg-user", source_ip="10.0.0.5", host="srv"):
    """Build a synthetic normalized event at ``seconds`` past 12:00:00 UTC."""
    minutes, secs = divmod(seconds, 60)
    return {
        "event_id": f"synthetic#L{n}",
        "timestamp": f"2026-12-04T12:{minutes:02d}:{secs:02d}.000000000Z",
        "host": host,
        "source_ip": source_ip,
        "username": username,
        "service": "ssh",
        "outcome": outcome,
        "raw_ref": {"path": "synthetic", "line": n},
    }


def failures_then_success(count, **fields):
    """``count`` failures one second apart, then a success one second later."""
    events = [event(n, n, "failed", **fields) for n in range(count)]
    events.append(event(count, count, "success", **fields))
    return events


class SharedExampleTests(unittest.TestCase):
    """Acceptance checks against the team's recorded lab captures."""

    def setUp(self):
        events = list(read_events([SAMPLE_EVENTS]))
        self.positive = [e for e in events if "login-sequence" in e["raw_ref"]["path"]]
        self.baseline = [e for e in events if "baseline" in e["raw_ref"]["path"]]

    def test_positive_example_produces_the_expected_alert(self):
        expected = json.loads(EXPECTED_ALERT.read_text(encoding="utf-8"))
        self.assertEqual(detect(self.positive), expected)

    def test_benign_baseline_produces_no_alert(self):
        self.assertEqual(detect(self.baseline), [])

    def test_full_sample_file_produces_one_alert(self):
        self.assertEqual(len(detect(self.positive + self.baseline)), 1)

    def test_every_evidence_id_exists_in_the_input(self):
        known = {e["event_id"] for e in self.positive}
        for alert in detect(self.positive):
            self.assertTrue(set(alert["evidence_ids"]) <= known)


class RuleTests(unittest.TestCase):
    """The done criteria from the phase 1 plan, plus edge cases."""

    def test_five_failures_then_success_alerts(self):
        alerts = detect(failures_then_success(5))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], RULE_ID)
        self.assertEqual(len(alerts[0]["evidence_ids"]), 6)
        self.assertEqual(alerts[0]["evidence_ids"][-1], "synthetic#L5")

    def test_four_failures_then_success_does_not_alert(self):
        self.assertEqual(detect(failures_then_success(4)), [])

    def test_failures_for_another_account_do_not_count(self):
        events = [event(n, n, "failed", username="alice") for n in range(5)]
        events.append(event(5, 5, "success", username="bob"))
        self.assertEqual(detect(events), [])

    def test_failures_from_another_source_ip_do_not_count(self):
        events = [event(n, n, "failed", source_ip="10.0.0.9") for n in range(5)]
        events.append(event(5, 5, "success"))
        self.assertEqual(detect(events), [])

    def test_failures_on_another_host_do_not_count(self):
        events = [event(n, n, "failed", host="other") for n in range(5)]
        events.append(event(5, 5, "success"))
        self.assertEqual(detect(events), [])

    def test_replaying_the_same_input_leaves_one_logical_alert(self):
        events = failures_then_success(5)
        first_run = detect(events)
        # Same input processed twice in one batch, and in a separate run.
        self.assertEqual(detect(events + events), first_run)
        self.assertEqual(detect(events), first_run)
        self.assertEqual(len(first_run), 1)

    def test_failures_older_than_five_minutes_are_ignored(self):
        events = [event(n, n, "failed") for n in range(5)]
        # First failure at 12:00:00, success at 12:05:01: only four remain.
        events.append(event(5, 301, "success"))
        self.assertEqual(detect(events), [])

    def test_failure_exactly_five_minutes_before_counts(self):
        events = [event(n, n, "failed") for n in range(5)]
        events.append(event(5, 300, "success"))  # first failure is 300 s old
        self.assertEqual(len(detect(events)), 1)

    def test_distinct_successes_each_evaluate_the_full_window(self):
        events = failures_then_success(5)
        events.append(event(6, 6, "success"))
        alerts = detect(events)
        self.assertEqual(len(alerts), 2)
        self.assertNotEqual(alerts[0]["alert_id"], alerts[1]["alert_id"])
        self.assertEqual(alerts[0]["evidence_ids"][:-1], alerts[1]["evidence_ids"][:-1])
        self.assertEqual(detect(events + events), alerts)

    def test_success_without_alert_preserves_failures_in_window(self):
        # Three failures, a success, then two more failures and a success.
        events = [event(n, n, "failed") for n in range(3)]
        events.append(event(3, 3, "success"))
        events += [event(n, n, "failed") for n in range(4, 6)]
        events.append(event(6, 6, "success"))
        alerts = detect(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["evidence_ids"],
                         [f"synthetic#L{n}" for n in [0, 1, 2, 4, 5, 6]])

    def test_equal_time_failures_do_not_count_until_later_success(self):
        events = [event(n, 5, "failed") for n in range(5)]
        events.append(event(5, 5, "success"))
        self.assertEqual(detect(events), [])
        self.assertEqual(detect(list(reversed(events))), [])
        events.append(event(6, 6, "success"))
        alerts = detect(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["evidence_ids"],
                         [f"synthetic#L{n}" for n in [0, 1, 2, 3, 4, 6]])
        self.assertEqual(detect(list(reversed(events))), alerts)

    def test_equal_time_failure_does_not_complete_threshold(self):
        events = [event(n, n, "failed") for n in range(4)]
        events += [event(4, 5, "failed"), event(5, 5, "success")]
        self.assertEqual(detect(events), [])
        self.assertEqual(detect(list(reversed(events))), [])

    def test_unsorted_input_gives_the_same_result(self):
        events = failures_then_success(5)
        self.assertEqual(detect(list(reversed(events))), detect(events))

    def test_invalid_outcome_is_rejected(self):
        bad = event(0, 0, "failed")
        bad["outcome"] = "denied"
        with self.assertRaises(ValueError):
            detect([bad])


class TimestampTests(unittest.TestCase):
    def test_nanosecond_precision_is_kept(self):
        a = parse_timestamp("2026-12-04T17:02:51.438521742Z")
        b = parse_timestamp("2026-12-04T17:02:51.438521743Z")
        self.assertEqual(b - a, 1)

    def test_short_fraction_is_padded(self):
        self.assertEqual(
            parse_timestamp("1970-01-01T00:00:01.5Z"), 1_500_000_000
        )

    def test_non_utc_timestamp_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_timestamp("2026-12-04T17:02:51+01:00")


if __name__ == "__main__":
    unittest.main()
