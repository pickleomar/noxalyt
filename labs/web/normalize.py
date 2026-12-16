"""Normalize append-only web evidence using the SSH lab's path/line conventions."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def normalize(paths):
    for path in paths:
        relative = path.resolve().relative_to(ROOT).as_posix()
        with path.open() as capture:
            for number, line in enumerate(capture, 1):
                raw = json.loads(line)
                yield {**raw, 'timestamp': datetime.fromisoformat(raw['timestamp']).astimezone(timezone.utc).isoformat().replace('+00:00', 'Z'),
                       'host': raw['service'], 'username': raw.get('username') or raw.get('actor'),
                       'event_id': f'{relative}#L{number}', 'raw_ref': {'path': relative, 'line': number}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('captures', nargs='+', type=Path)
    parser.add_argument('-o', '--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve() in [p.resolve() for p in args.captures]:
        parser.error('Output cannot overwrite raw evidence')
    events = list(normalize(args.captures))
    with args.output.open('w') as output:
        for event in events:
            output.write(json.dumps(event) + '\n')
