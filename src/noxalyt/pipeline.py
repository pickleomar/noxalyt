"""Process SSH and web lab captures into evidence for investigation."""

import argparse
import json
import math
from dataclasses import replace
from pathlib import Path
import time

from noxalyt.ingest.ssh import normalize
from noxalyt.ingest.web_capture import generate, verify_capture
from noxalyt.ingest.web_live import WebJournal
from noxalyt.ingest.web import normalize as normalize_web
from noxalyt.detection.ssh_bruteforce import detect
from noxalyt.detection.web_batch import run_detection
from noxalyt.detection.web_bursts import RULES
from noxalyt.detection.web_semantics import DEFAULT_POLICY as DEFAULT_SEMANTIC_POLICY
from noxalyt.investigation import investigate_ssh
from noxalyt.paths import LOCAL_DATA, ROOT, SSH_SAMPLE, check_outputs
from noxalyt.review import build_web_review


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


def run_live_web(args):
    run_id = resolve_web_run(args.run)
    journal = WebJournal(run_id, args.tenant, args.deployment)
    if args.source == "snapshot-web":
        path, manifest = journal.snapshot()
        print(f"Published {manifest['events']} scoped events: {path}")
        return
    if args.source == "shadow-web":
        from noxalyt.shadow import ShadowWorker

        worker = ShadowWorker(journal, adapter=args.adapter)
        print(f"Watching {journal.database}; shadow feed: {worker.directory}", flush=True)
        try:
            while True:
                report = worker.publish_if_changed()
                if report:
                    print(json.dumps(report), flush=True)
                if args.once:
                    return
                time.sleep(args.poll_seconds)
        except KeyboardInterrupt:
            print("Shadow detector stopped.")
        return
    print(f"Following {journal.source} into {journal.directory}", flush=True)
    try:
        while True:
            counts = journal.poll()
            if counts or args.once:
                print(json.dumps(counts), flush=True)
            if counts.get("oversized"):
                raise ValueError(counts["oversized"])
            if args.once:
                return
            time.sleep(args.poll_seconds)
    except KeyboardInterrupt:
        print("Collector stopped. Committed positions were saved.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=["ssh", "web", "detect-web", "investigate-web", "live-web", "snapshot-web", "shadow-web"])
    parser.add_argument("captures", nargs="*", type=Path,
                        help="saved captures (defaults to the SSH samples or latest web run)")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--run", help="web run ID under data/local/web/runs")
    parser.add_argument("--generate", action="store_true",
                        help="generate ordinary web traffic before processing the latest run")
    parser.add_argument("--port", type=int, help="local web port for --generate (default: 8080)")
    parser.add_argument("--input-dir", type=Path, help="normalized batch for detect-web")
    parser.add_argument("--window-seconds", type=int, help="sign-in correlation window for detect-web (default: 300)")
    parser.add_argument("--detection-dir", type=Path, help="specific detection output to investigate")
    parser.add_argument("--adapter", choices=["market", "enpcs", "canonical"],
                        help="normalized source adapter for detect-web or shadow-web")
    parser.add_argument("--alert-threshold", type=int, help="minimum evidence score for detect-web (default: 4)")
    parser.add_argument("--session-version", type=int, choices=(1, 2),
                        help="session rule version (default: 2, use 1 only for historical Market replay)")
    parser.add_argument("--burst", action="append", nargs=3, metavar=("RULE", "COUNT", "SECONDS"),
                        help="override a burst threshold and window: " + ", ".join(RULES))
    parser.add_argument("--semantic-window-seconds", type=int,
                        help="semantic session/reset/content correlation window (default: 300)")
    parser.add_argument("--search-window-seconds", type=int,
                        help="slow-search burst window in seconds (default: 60)")
    parser.add_argument("--search-threshold", type=int,
                        help="slow searches needed for a latency alert (default: 5)")
    parser.add_argument("--search-min-duration-ms", type=float,
                        help="minimum slow-search duration in milliseconds (default: 200)")
    parser.add_argument("--purchase-window-seconds", type=int,
                        help="overlapping-purchase correlation window in seconds (default: 10)")
    parser.add_argument("--sql-window-seconds", type=int,
                        help="SQL statement burst window in seconds (default: 60)")
    parser.add_argument("--sql-threshold", type=int,
                        help="SQL statement events needed for a burst alert (default: 3)")
    parser.add_argument("--tenant", help="local tenant label for a live web journal")
    parser.add_argument("--deployment", help="deployment label for a live web journal")
    parser.add_argument("--once", action="store_true", help="run one live collection or shadow detection iteration")
    parser.add_argument("--poll-seconds", type=float, help="poll interval in seconds (collector defaults to 1, shadow to 5)")
    args = parser.parse_args()
    live = args.source in {"live-web", "snapshot-web", "shadow-web"}
    if live and (not (args.run and args.tenant and args.deployment) or args.output_dir or args.captures):
        parser.error("live-web, snapshot-web and shadow-web require --run, --tenant and --deployment without other paths")
    if not live and (args.tenant is not None or args.deployment is not None):
        parser.error("--tenant and --deployment require live-web, snapshot-web or shadow-web")
    if args.source not in {"live-web", "shadow-web"} and (args.once or args.poll_seconds is not None):
        parser.error("--once and --poll-seconds require live-web or shadow-web")
    if args.poll_seconds is not None and (not math.isfinite(args.poll_seconds) or args.poll_seconds <= 0):
        parser.error("--poll-seconds must be finite and positive")
    if args.poll_seconds is None:
        args.poll_seconds = 5 if args.source == "shadow-web" else 1
    if args.generate and (args.source != "web" or args.captures or args.run):
        parser.error("--generate requires web and the latest run, without explicit captures")
    if args.run and (args.source == "ssh" or args.captures or args.input_dir):
        parser.error("--run requires a web stage without explicit inputs")
    if args.source not in {"detect-web", "shadow-web"} and args.adapter is not None:
        parser.error("--adapter requires detect-web or shadow-web")
    other_detection_options = (
        args.input_dir, args.window_seconds, args.alert_threshold, args.session_version, args.burst,
        args.semantic_window_seconds, args.search_window_seconds, args.search_threshold,
        args.search_min_duration_ms, args.purchase_window_seconds, args.sql_window_seconds,
        args.sql_threshold,
    )
    if args.source != "detect-web" and any(value is not None for value in other_detection_options):
        parser.error("detection input and rule options require detect-web")
    if args.source == "detect-web" and (args.captures or not (args.run or args.input_dir)):
        parser.error("detect-web requires --run or --input-dir")
    if args.port is not None and not args.generate:
        parser.error("--port requires --generate")
    if args.detection_dir and args.source != "investigate-web":
        parser.error("--detection-dir requires investigate-web")
    if args.source == "investigate-web" and not args.run:
        parser.error("investigate-web requires --run")
    try:
        if live:
            run_live_web(args)
            return
        if args.source == "investigate-web":
            run_dir = resolve_web_run(args.run)
            findings, outputs = build_web_review(
                run_dir / "normalized", args.detection_dir or run_dir / "detection",
                args.output_dir or run_dir / "review")
            confirmed = sum(finding["status"] == "confirmed" for finding in findings)
            print(f"Web investigation: {len(findings)} findings ({confirmed} verified matches)")
        elif args.source == "detect-web":
            input_dir = args.input_dir or resolve_web_run(args.run) / "normalized"
            output_dir = args.output_dir or (
                input_dir.parent / "detection" if args.run else LOCAL_DATA / "web/detection"
            )
            window = args.window_seconds if args.window_seconds is not None else 300
            threshold = args.alert_threshold if args.alert_threshold is not None else 4
            rules = RULES.copy()
            for name, count, seconds in args.burst or ():
                if name not in rules:
                    parser.error(f"unknown burst rule: {name}")
                rules[name] = replace(rules[name], threshold=int(count), window_seconds=int(seconds))
            if args.session_version == 1 and args.alert_threshold is not None:
                parser.error("--alert-threshold requires session version 2")
            semantic_overrides = {
                "window_seconds": args.semantic_window_seconds,
                "search_window_seconds": args.search_window_seconds,
                "search_threshold": args.search_threshold,
                "search_min_duration_ms": args.search_min_duration_ms,
                "purchase_window_seconds": args.purchase_window_seconds,
                "sql_window_seconds": args.sql_window_seconds,
                "sql_threshold": args.sql_threshold,
            }
            semantic_overrides = {key: value for key, value in semantic_overrides.items()
                                  if value is not None}
            if args.session_version == 1 and semantic_overrides:
                parser.error("semantic rule options require session version 2")
            semantic_policy = replace(DEFAULT_SEMANTIC_POLICY, **semantic_overrides)
            alerts, report, outputs = run_detection(
                input_dir, output_dir, window, args.adapter or "market", threshold,
                burst_rules=tuple(rules.values()), session_version=args.session_version or 2,
                semantic_policy=semantic_policy)
            print(f"Web detection: {report['event_count']} events -> {len(alerts)} alerts, "
                  f"{report['observation_count']} observations ({report['coverage']['status']})")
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
