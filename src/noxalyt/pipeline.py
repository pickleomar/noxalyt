"""Process SSH and web lab captures into evidence for investigation."""

import argparse
import json
from pathlib import Path

from noxalyt.ingest.ssh import normalize
from noxalyt.ingest.web_capture import generate, verify_capture
from noxalyt.ingest.web import normalize as normalize_web
from noxalyt.detection.ssh_bruteforce import detect
from noxalyt.detection.web_batch import run_detection
from noxalyt.investigation import investigate_ssh
from noxalyt.paths import LOCAL_DATA, ROOT, SSH_SAMPLE


def check_outputs(captures, outputs):
    destinations = {path.resolve() for path in outputs.values()}
    if len(destinations) != len(outputs):
        raise ValueError("output files must have distinct destinations")
    if {path.resolve() for path in captures} & destinations:
        raise ValueError("outputs must not overwrite raw captures")


def index_events(records):
    unique = {}
    evidence = {}
    for event in records:
        event_id = event["event_id"]
        unique.setdefault(event_id, event)
        entry = evidence.setdefault(event_id, {"raw_sha256": event["raw_sha256"], "raw_refs": []})
        if event["raw_ref"] not in entry["raw_refs"]:
            entry["raw_refs"].append(event["raw_ref"])
    return unique, evidence


def run(captures, output_dir):
    outputs = {name: output_dir / f"ssh-{name}.{extension}"
               for name, extension in [("events", "jsonl"), ("alerts", "jsonl"),
                                       ("evidence", "json"), ("investigations", "jsonl")]}
    check_outputs(captures, outputs)
    unique, evidence = index_events(normalize(captures))
    events = list(unique.values())
    alerts = detect(events)
    investigations = [investigate_ssh(alert, unique, evidence, ROOT) for alert in alerts]
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, records in [("events", events), ("alerts", alerts), ("investigations", investigations)]:
        outputs[name].write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    outputs["evidence"].write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    return events, alerts, outputs


def run_web(captures, output_dir, request_ids=None):
    outputs = {"events": output_dir / "web-events.jsonl",
               "evidence": output_dir / "web-evidence.json"}
    check_outputs(captures, outputs)
    unique, evidence = index_events(normalize_web(captures))
    events = list(unique.values())
    if request_ids is not None:
        verify_capture(events, request_ids)
    output_dir.mkdir(parents=True, exist_ok=True)
    outputs["events"].write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    outputs["evidence"].write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    return events, outputs


def local_web_runs():
    return LOCAL_DATA / "web/runs"


def resolve_web_run(run_id):
    if not run_id or Path(run_id).name != run_id or run_id in {".", ".."}:
        raise ValueError("run ID must be a single directory name")
    runs = local_web_runs().resolve()
    run = (runs / run_id).resolve()
    if run.parent != runs or not run.is_dir():
        raise ValueError(f"web run {run_id!r} was not found under data/local/web/runs")
    return run


def latest_web_capture():
    marker = LOCAL_DATA / "web/.last-run"
    if marker.exists():
        run = resolve_web_run(marker.read_text(encoding="utf-8").strip())
        return run.name, run / "raw"

    # Older lab launches put the raw streams directly in labs/web/runs.
    legacy = Path((ROOT / "labs/web/.last-run").read_text(encoding="utf-8").strip())
    run = (ROOT / legacy).resolve()
    if run.parent != (ROOT / "labs/web/runs").resolve() or not run.is_dir():
        raise ValueError("the legacy web capture must be under labs/web/runs")
    return run.name, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=["ssh", "web", "detect-web"])
    parser.add_argument("captures", nargs="*", type=Path,
                        help="saved captures (defaults to the SSH samples or latest web run)")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--run", help="web run ID under data/local/web/runs")
    parser.add_argument("--generate", action="store_true",
                        help="generate ordinary web traffic before processing the latest run")
    parser.add_argument("--port", type=int, help="local web port for --generate (default: 8080)")
    parser.add_argument("--input-dir", type=Path, help="normalized batch for detect-web")
    parser.add_argument("--window-seconds", type=int, help="sign-in correlation window for detect-web (default: 300)")
    args = parser.parse_args()
    if args.generate and (args.source != "web" or args.captures or args.run):
        parser.error("--generate requires web and the latest run, without explicit captures")
    if args.run and (args.source == "ssh" or args.captures or args.input_dir):
        parser.error("--run requires web or detect-web without explicit inputs")
    if args.source != "detect-web" and (args.input_dir or args.window_seconds is not None):
        parser.error("--input-dir and --window-seconds require detect-web")
    if args.source == "detect-web" and (args.captures or not (args.run or args.input_dir)):
        parser.error("detect-web requires --run or --input-dir")
    if args.port is not None and not args.generate:
        parser.error("--port requires --generate")
    try:
        if args.source == "detect-web":
            input_dir = args.input_dir or resolve_web_run(args.run) / "normalized"
            output_dir = args.output_dir or (
                input_dir.parent / "detection" if args.run else LOCAL_DATA / "web/detection"
            )
            window = args.window_seconds if args.window_seconds is not None else 300
            alerts, report, outputs = run_detection(input_dir, output_dir, window)
            print(f"Web detection: {report['event_count']} events -> {len(alerts)} review alerts")
        elif args.source == "ssh":
            captures = args.captures or [SSH_SAMPLE / "raw/baseline.txt",
                                         SSH_SAMPLE / "raw/login-sequence.txt"]
            if args.output_dir:
                output_dir = args.output_dir
            elif args.captures:
                parent = captures[0].resolve().parent
                output_dir = (parent.parent / "normalized" if parent.name == "raw"
                              and parent.is_relative_to(LOCAL_DATA / "ssh/runs")
                              else LOCAL_DATA / "ssh/replay")
            else:
                output_dir = SSH_SAMPLE / "normalized"
            events, alerts, outputs = run(captures, output_dir)
            print(f"SSH: {len(events)} events -> {len(alerts)} alerts")
        else:
            if args.captures:
                capture_dir = args.captures[0].resolve().parent
                run_id = (capture_dir.parent if capture_dir.name == "raw" else capture_dir).name
            elif args.run:
                run_dir = resolve_web_run(args.run)
                run_id, capture_dir = run_dir.name, run_dir / "raw"
            else:
                run_id, capture_dir = latest_web_capture()
            captures = args.captures or [capture_dir / "nginx.jsonl", capture_dir / "application.jsonl"]
            output_dir = args.output_dir or local_web_runs() / run_id / "normalized"
            request_ids = generate(args.port if args.port is not None else 8080) if args.generate else None
            events, outputs = run_web(captures, output_dir, request_ids)
            proxy_count = sum(event["service"] == "web-nginx" for event in events)
            print(f"Web: {len(events)} events ({proxy_count} proxy, {len(events) - proxy_count} application)")

    except (OSError, ValueError) as error:
        parser.error(str(error))
    for name, path in outputs.items():
        print(f"{name}: {path}")


if __name__ == "__main__":
    main()
