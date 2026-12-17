"""Detect a successful SSH login preceded by repeated failures.

Agreed rule for phase 1:
    Raise one alert when a successful SSH login is preceded by at least five
    failures in the previous five minutes for the same host, source_ip and
    username.

Input: normalized events (one JSON object per line), as produced by
``labs/ssh/normalize.py``. Output: alerts with the handoff fields agreed for
the investigation stage (``alert_id``, ``rule_id``, ``triggered_at``,
``evidence_ids``), plus the matched host, source_ip and username for context.

The detector only uses the standard library and never reads expected outputs:
everything it needs comes from the events themselves.
"""

import argparse
from collections import defaultdict, deque
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from uuid import NAMESPACE_URL, uuid5


RULE_ID = "ssh-success-after-failures"

# Rule parameters. They are the agreed rule, not values tuned to the sample.
MIN_FAILURES = 5
WINDOW_NS = 5 * 60 * 1_000_000_000  # five minutes, in nanoseconds

# Fields every input event must carry (the collection -> detection handoff).
REQUIRED_FIELDS = (
    "event_id",
    "timestamp",
    "host",
    "source_ip",
    "username",
    "service",
    "outcome",
)
OUTCOMES = {"failed", "success"}


def parse_timestamp(value):
    """Convert an RFC 3339 UTC timestamp to integer nanoseconds since the epoch.

    The lab records nanosecond precision (e.g. ``17:02:49.852317508Z``), which
    ``datetime`` would truncate to microseconds. Working in integer
    nanoseconds keeps ordering and window boundaries exact.
    """
    if not value.endswith("Z"):
        raise ValueError(f"timestamp must be UTC and end with 'Z': {value!r}")
    seconds_part, _, fraction = value[:-1].partition(".")
    if fraction and not fraction.isdigit():
        raise ValueError(f"invalid fractional seconds: {value!r}")
    if len(fraction) > 9:
        raise ValueError(f"more than nanosecond precision: {value!r}")
    moment = datetime.strptime(seconds_part, "%Y-%m-%dT%H:%M:%S")
    whole_seconds = int(moment.replace(tzinfo=timezone.utc).timestamp())
    # Right-pad the fraction to 9 digits so ".5" means 500 000 000 ns.
    return whole_seconds * 1_000_000_000 + int(fraction.ljust(9, "0") or 0)


def validate(event):
    """Raise ValueError if an event does not match the agreed handoff format."""
    missing = [field for field in REQUIRED_FIELDS if not event.get(field)]
    if missing:
        label = event.get("event_id", "<no event_id>")
        raise ValueError(f"event {label} is missing {', '.join(missing)}")
    if event["outcome"] not in OUTCOMES:
        raise ValueError(
            f"event {event['event_id']} has unknown outcome {event['outcome']!r}"
        )


def detect(events):
    """Return the alerts raised by the rule, ordered by trigger time.

    Behaviour worth knowing:

    * Events are grouped by (host, source_ip, username); failures for one
      account, source or host never count towards another.
    * Only failures strictly before the success and no more than five minutes
      older than it are counted.
    * Each success is evaluated against the full preceding five-minute
      window. Earlier successes do not reset the failure count.
    * Events with the same ``event_id`` are counted once, so replaying or
      concatenating the same input still produces one logical alert.
    * The input does not need to be sorted.
    """
    # Deduplicate by event_id, keeping the first copy. A replayed record must
    # not inflate the failure count or trigger a second alert.
    unique = {}
    for event in events:
        validate(event)
        unique.setdefault(event["event_id"], event)

    # Process successes before failures at the same timestamp: equal-time
    # failures are not strictly earlier. Event IDs make ties independent of
    # input order, including the order of evidence IDs in an alert.
    ordered = sorted(
        (
            (parse_timestamp(event["timestamp"]), event)
            for event in unique.values()
            if event["service"] == "ssh"
        ),
        key=lambda item: (item[0], item[1]["outcome"] == "failed", item[1]["event_id"]),
    )

    # Recent failures per (host, source_ip, username), oldest first.
    recent_failures = defaultdict(deque)
    alerts = []

    for time_ns, event in ordered:
        key = (event["host"], event["source_ip"], event["username"])
        failures = recent_failures[key]

        # Expire history on every event, including long failure-only runs.
        while failures and time_ns - failures[0][0] > WINDOW_NS:
            failures.popleft()

        if event["outcome"] == "failed":
            failures.append((time_ns, event["event_id"]))
            continue

        if len(failures) >= MIN_FAILURES:
            alerts.append(build_alert(event, [event_id for _, event_id in failures]))

    return alerts


def build_alert(success, failure_ids):
    """Build the alert handed to the investigation stage.

    ``alert_id`` is derived from the rule and the triggering success, never
    from the wall clock or a random value, so running the detector again on
    the same events produces the same ID. ``triggered_at`` is the time of the
    success itself, for the same reason.
    """
    identity = f"noxalyt:{RULE_ID}:v1:{success['event_id']}"
    return {
        "alert_id": f"alt_{uuid5(NAMESPACE_URL, identity)}",
        "rule_id": RULE_ID,
        "triggered_at": success["timestamp"],
        # Matching failures in time order, then the triggering success.
        "evidence_ids": [*failure_ids, success["event_id"]],
        "host": success["host"],
        "source_ip": success["source_ip"],
        "username": success["username"],
    }


def read_events(paths):
    """Yield events from JSON Lines files, skipping blank lines."""
    for path in paths:
        with path.open(encoding="utf-8") as events:
            for line_number, line in enumerate(events, start=1):
                if not line.strip():
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path}:{line_number}: {error}") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("events", nargs="+", type=Path, help="normalized .jsonl files")
    parser.add_argument(
        "-o", "--output", type=Path, help="alerts .jsonl file (default: stdout)"
    )
    args = parser.parse_args()
    if args.output and any(args.output.resolve() == p.resolve() for p in args.events):
        parser.error("output must not overwrite an input file")
    try:
        alerts = detect(read_events(args.events))
    except (OSError, ValueError) as error:
        parser.error(str(error))

    lines = [json.dumps(alert, ensure_ascii=False) + "\n" for alert in alerts]
    if args.output is None:
        sys.stdout.writelines(lines)
        return
    # Overwrite rather than append, so rerunning gives the same file.
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as output:
        output.writelines(lines)


if __name__ == "__main__":
    main()
