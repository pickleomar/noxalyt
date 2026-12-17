"""Normalize timestamped OpenSSH password records without modifying captures."""

import argparse
import hashlib
import json
from pathlib import Path
import re
from uuid import NAMESPACE_URL, uuid5


ROOT = Path(__file__).resolve().parents[2]
RECORD = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+"
    r"(?:sshd\[\d+\]:\s+)?(?P<result>Accepted|Failed) password for "
    r"(?:invalid user )?(?P<username>\S+) from (?P<source_ip>\S+) port \d+\b"
)


def normalize(paths):
    """Yield records in input order, retaining original physical line numbers."""
    for path in paths:
        relative = path.resolve().relative_to(ROOT).as_posix()
        with path.open(encoding="utf-8") as capture:
            for line_number, line in enumerate(capture, start=1):
                match = RECORD.search(line)
                if match is None:
                    continue
                # Identity follows the source record, not its filename or position.
                raw_sha256 = hashlib.sha256(line.rstrip("\r\n").encode("utf-8")).hexdigest()
                yield {
                    "event_id": f"evt_{uuid5(NAMESPACE_URL, 'noxalyt:ssh:ssh-server:' + raw_sha256)}",
                    "timestamp": match["timestamp"],
                    "host": "ssh-server",
                    "source_ip": match["source_ip"],
                    "username": match["username"],
                    "service": "ssh",
                    "outcome": "success" if match["result"] == "Accepted" else "failed",
                    "raw_ref": {"path": relative, "line": line_number},
                    "raw_sha256": raw_sha256,
                }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", nargs="+", type=Path)
    parser.add_argument("-o", "--output", required=True, type=Path)
    args = parser.parse_args()
    if any(args.output.resolve() == path.resolve() for path in args.captures):
        parser.error("output must not overwrite an input capture")
    try:
        events = list(normalize(args.captures))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as output:
        for event in events:
            output.write(json.dumps(event, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
