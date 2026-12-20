"""Normalize proxy and application JSONL with stable IDs and raw references."""

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from noxalyt.paths import ROOT
SERVICES = {"web-nginx", "web-app"}
TIMESTAMP = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})"
)


def utc_timestamp(value):
    match = TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("expected an ISO timestamp with an explicit UTC offset")
    seconds, fraction, offset = match.groups()
    instant = datetime.fromisoformat(seconds + ("+00:00" if offset == "Z" else offset))
    return instant.astimezone(timezone.utc).isoformat(timespec="seconds")[:-6] + (fraction or "") + "Z"


def normalize_record(line, reference, expected_service=None):
    """Normalize one original record without tying its identity to a filename."""
    if not line.strip():
        return None
    raw = json.loads(line)
    if not isinstance(raw, dict):
        raise ValueError("expected a JSON object")
    service = raw.get("service")
    if not isinstance(service, str) or service not in SERVICES:
        raise ValueError("unknown web capture service")
    if expected_service is not None and service != expected_service:
        raise ValueError(f"unexpected service for this stream: {service}")
    timestamp = utc_timestamp(raw.get("timestamp"))
    if service == "web-app" and not isinstance(raw.get("event_type"), str):
        raise ValueError("application event is missing its type")
    if raw.get("request_id") is not None and not isinstance(raw["request_id"], str):
        raise ValueError("invalid request ID")
    digest = hashlib.sha256(line.rstrip("\r\n").encode("utf-8")).hexdigest()
    return {
        **raw,
        "timestamp": timestamp,
        "host": service,
        "username": raw.get("username") or raw.get("actor"),
        "event_type": "http_access" if service == "web-nginx" else raw["event_type"],
        "request_id": raw.get("request_id"),
        "event_id": f"evt_{uuid5(NAMESPACE_URL, f'noxalyt:web:{service}:{digest}')}",
        "raw_ref": reference,
        "raw_sha256": digest,
    }


def normalize(paths):
    """Yield records in file order and preserve event-specific fields."""
    for path in paths:
        relative = path.resolve().relative_to(ROOT).as_posix()
        with path.open(encoding="utf-8") as capture:
            for number, line in enumerate(capture, 1):
                try:
                    event = normalize_record(line, {"path": relative, "line": number})
                except (TypeError, ValueError) as error:
                    raise ValueError(f"{relative}:{number}: {error}") from error
                if event is not None:
                    yield event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", nargs="+", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve() in {p.resolve() for p in args.captures}:
        parser.error("output cannot overwrite raw evidence")
    try:
        events = list(normalize(args.captures))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
