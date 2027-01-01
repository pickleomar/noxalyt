"""Replay reviewed SOC cases through a deterministic baseline and local models."""

import argparse
from collections import Counter
from contextlib import contextmanager, nullcontext
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
from pathlib import Path
import shutil
from statistics import median
import subprocess
import threading
import time

from noxalyt.detection.time import parse_timestamp
from noxalyt.paths import ROOT
from noxalyt.serving import (
    SERVING_REGISTRY_VERSION, VersionedServingAdapter, serving_config_for,
)
from noxalyt.serving.providers import create_client, load_profile
from noxalyt.serving.telemetry import measure_batch
from noxalyt.slm.evidence import build_packet
from noxalyt.slm.investigate import (
    MODELS, NEXT_STEPS, VERDICTS, InferenceSettings, InvalidInvestigationResponse, InvestigationError, OllamaClient,
)


def rules_baseline(packet):
    """Apply a small triage baseline to the same pseudonymized facts."""
    events = packet["events"]
    claims = []
    for kind in sorted({row["kind"] for row in events}):
        ids = [row["evidence_id"] for row in events if row["kind"] == kind][:8]
        claims.append({"kind": kind, "text": kind.replace("_", " "), "evidence_ids": ids})
    if packet["unavailable_evidence_count"] or not events:
        return {"verdict": "insufficient_evidence", "risk": "unknown", "claims": claims,
                "limitations": ["Cited telemetry is missing."], "next_step": NEXT_STEPS["insufficient_evidence"]}

    def earlier(candidate, current):
        delta = parse_timestamp(current["timestamp"]) - parse_timestamp(candidate["timestamp"])
        return 0 < delta <= 300 * 1_000_000_000

    # The pilot rules look for repeated SSH failures before a success,
    # or a web session client change corroborated by a network change.
    verdict = "routine"
    for row in events:
        if row["kind"] == "ssh_login_success" and row.get("actor") and row.get("source"):
            failures = sum(other["kind"] == "ssh_login_failure" and other.get("actor") == row["actor"]
                           and other.get("source") == row["source"] and earlier(other, row)
                           for other in events)
            if failures >= 5:
                verdict = "review"
        elif row["kind"] == "web_client_change" and all(row.get(key) for key in ("actor", "session")):
            linked = [other for other in events if other.get("actor") == row["actor"]
                      and other.get("session") == row["session"] and earlier(other, row)]
            requests = {}
            for other in events:
                if other["kind"] == "http_request" and other.get("request") and other.get("network"):
                    requests.setdefault(other["request"], []).append(other["network"])
            start = next((other for other in reversed(linked) if other["kind"] == "web_login_success"), None)
            prior = next((other for other in reversed(linked) if other["kind"] == "web_client_change"), None)
            if start and prior and earlier(start, prior) and prior.get("request") != row.get("request"):
                before, after = requests.get(start.get("request"), []), requests.get(row.get("request"), [])
                if (len(before) == len(after) == 1 and before[0] != after[0]
                        and prior.get("current_client") == row.get("previous_client")):
                    verdict = "review"
                    continue
            if verdict != "review":
                verdict = "insufficient_evidence"
    return {"verdict": verdict, "risk": {"routine": "low", "review": "medium"}.get(verdict, "unknown"),
            "claims": claims, "limitations": ["Lab triage flags behavior and does not establish compromise."],
            "next_step": NEXT_STEPS[verdict]}


def _percentile(samples, fraction):
    if not samples:
        return None
    ordered = sorted(samples)
    return ordered[max(0, int(fraction * len(ordered) + .999999) - 1)]


ANSWERED_VERDICTS = frozenset({"routine", "review"})


def _classification_metrics(rows):
    cases = len(rows)
    # Count each expected/predicted pair. A review case called routine
    # increments ("review", "routine"). A rejected reply goes under "failed".
    counts = Counter((row["expected"], row.get("predicted", "failed")) for row in rows)
    # Insufficient evidence is a valid reply but counts as an abstention.
    # Coverage and abstention rate both use all cases as the denominator.
    valid = sum("predicted" in row for row in rows)
    answered = sum(row.get("predicted") in ANSWERED_VERDICTS for row in rows)
    abstentions = sum(row.get("predicted") == "insufficient_evidence" for row in rows)
    failures = cases - valid
    validation_failures = sum(row.get("failure_type") == "validation" for row in rows)
    matches = sum(counts[label, label] for label in VERDICTS)
    per_label = {}
    for label in VERDICTS:
        # For "review", recall asks how many cases that needed review we caught.
        # Precision asks how many cases we flagged really needed review.
        tp = counts[label, label]
        positives = sum(value for (actual, _), value in counts.items() if actual == label)
        predicted = sum(value for (_, chosen), value in counts.items() if chosen == label)
        per_label[label] = {"support": positives, "precision": tp / predicted if predicted else 0,
                            "recall": tp / positives if positives else None,
                            "f1": 2 * tp / (positives + predicted) if positives else None}
    supported = [row["f1"] for row in per_label.values() if row["f1"] is not None]
    failure_reasons = Counter(
        reason for row in rows
        if (reason := row.get("failure_reason") or row.get("metrics", {}).get("failure_reason"))
    )
    return {
        "cases": cases, "valid_responses": valid, "answered": answered, "abstentions": abstentions,
        "failures": failures, "validation_failures": validation_failures,
        "failure_reasons": dict(sorted(failure_reasons.items())),
        "coverage": answered / cases if cases else None,
        "abstention_rate": abstentions / cases if cases else None,
        "failure_rate": failures / cases if cases else None,
        "validation_failure_rate": validation_failures / cases if cases else None,
        "accuracy": matches / cases if cases else None,
        "accuracy_on_valid_responses": matches / valid if valid else None,
        "macro_f1_supported_labels": sum(supported) / len(supported) if supported else None,
        "per_label": per_label,
        "confusion": {label: {other: counts[label, other] for other in [*VERDICTS, "failed"]}
                      for label in VERDICTS},
    }


def summarize(rows):
    # Score all results for this model before breaking them down by family.
    summary = _classification_metrics(rows)

    def metrics(key, subset=rows):
        return [row["metrics"][key] for row in subset if row.get("metrics", {}).get(key) is not None]

    latency = metrics("elapsed_s")
    timing = {}
    # Cold timings include cases where Ollama had to load the model.
    for label, loaded in (("cold", False), ("warm", True)):
        times = metrics("elapsed_s", [row for row in rows if row.get("metrics", {}).get("was_loaded") is loaded])
        timing[label] = {"n": len(times), "median": median(times) if times else None,
                         "p95": _percentile(times, .95)}
    summary.update({
        "latency_s": {"median": median(latency) if latency else None, "p95": _percentile(latency, .95),
                      **timing},
        "first_visible_token_s_p95": _percentile(metrics("first_visible_token_s"), .95),
        "tokens_per_second_median": median(values) if (values := metrics("tokens_per_second")) else None,
        "peak_sampled_host_used_bytes": max(metrics("peak_sampled_host_used_bytes"), default=None),
        "peak_sampled_gpu_used_mib": max(metrics("peak_sampled_gpu_used_mib"), default=None),
    })
    # Reuse the same scoring for a smaller group, such as feed_action_control.
    families = sorted({row["family"] for row in rows if row.get("family")})
    if families:
        summary["by_family"] = {
            family: _classification_metrics([row for row in rows if row.get("family") == family])
            for family in families
        }
    return summary


@contextmanager
def resources():
    """Sample machine-wide RAM and GPU use in a dedicated local benchmark."""
    peaks = {}
    stop = threading.Event()
    nvidia = shutil.which("nvidia-smi")

    def sample():
        while not stop.is_set():
            try:
                memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
                used = (int(memory["MemTotal"].split()[0]) - int(memory["MemAvailable"].split()[0])) * 1024
                peaks["peak_sampled_host_used_bytes"] = max(peaks.get("peak_sampled_host_used_bytes", 0), used)
            except (OSError, ValueError, KeyError):
                pass
            if nvidia:
                try:
                    report = subprocess.run(
                        [nvidia, "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
                        capture_output=True, text=True, timeout=1, check=True,
                    )
                    used = sum(int(line) for line in report.stdout.splitlines())
                    peaks["peak_sampled_gpu_used_mib"] = max(peaks.get("peak_sampled_gpu_used_mib", 0), used)
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
            stop.wait(.25)

    # Sample while inference runs, then stop even if the model call fails.
    worker = threading.Thread(target=sample, daemon=True)
    worker.start()
    try:
        yield peaks
    finally:
        stop.set()
        worker.join()


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_benchmark(manifest_path, labels_path, output, models, client, split="pilot", *, concurrency=1):
    """Evaluate each model on identical packets. Gold labels never reach inference."""
    profile = getattr(client, "profile", None)
    if type(concurrency) is not int or not 1 <= concurrency <= 32:
        raise ValueError("Concurrency must be between 1 and 32")
    if profile and any(name not in ("rules", profile.alias) for name in models):
        raise ValueError("Benchmark alias does not match serving profile")
    # The manifest says which evidence to open. The answer key supplies the
    # expected verdict and family used by the scorer.
    manifest = json.loads(manifest_path.read_text())
    gold = json.loads(labels_path.read_text())
    # Keep related windows from the same capture together across splits.
    groups = {}
    for case in manifest["cases"]:
        if case["group"] in groups and groups[case["group"]] != case["split"]:
            raise ValueError("Cases from the same capture group must share a split.")
        groups[case["group"]] = case["split"]
    selected = [case for case in manifest["cases"] if case["split"] == split]
    if not selected:
        raise ValueError(f"No cases in split {split}.")
    if len({case["id"] for case in selected}) != len(selected):
        raise ValueError("Case IDs must be unique within a split.")
    projection = manifest.get("projection", "default")
    if projection not in {"default", "web-audit-v1", "web-audit-v2"}:
        raise ValueError("Unknown investigation evidence projection.")
    if projection in {"web-audit-v1", "web-audit-v2"} and "rules" in models:
        raise ValueError("The pilot rules baseline does not cover these web audit scenarios.")
    output.mkdir(parents=True, exist_ok=True)
    # Build each packet once so every model sees the same evidence. For example,
    # the ENPCS feed case refers to four records from one request. build_packet
    # verifies the raw lines and gives them a shared case-local request alias.
    packets = []
    for case in selected:
        evidence = json.loads((ROOT / case["evidence_index"]).read_text())
        # Some pilot cases deliberately withhold a referenced record.
        available = {key: value for key, value in evidence.items() if key not in case.get("omit", [])}
        alert_priority = {
            key: case[key]
            for key in ("anchor_event_id", "trigger_event_id", "priority_event_ids")
            if key in case
        }
        packet = build_packet(
            case["evidence_ids"], available, ROOT,
            web_audit=projection == "web-audit-v1",
            projection=projection if projection != "default" else None,
            priority_ids=case.get("priority_event_ids"),
            alert=alert_priority or None,
        )
        if projection in {"web-audit-v1", "web-audit-v2"} and packet["unavailable_evidence_count"]:
            raise ValueError(f"Unavailable observations in {case['id']}.")
        packets.append((case, packet))
    # Record the dataset and Git revision so the report can be traced back.
    report = {"split": split, "projection": projection, "capture_groups": sorted({case["group"] for case in selected}),
              "manifest_sha256": _digest(manifest_path), "labels_sha256": _digest(labels_path), "models": {}}
    settings = getattr(client, "settings", None)
    if settings is not None:
        report["inference_settings"] = {"context": settings.context, "output_tokens": settings.output_tokens}
    report["serving_registry_version"] = SERVING_REGISTRY_VERSION
    report["serving_configs"] = {
        model: serving_config_for(model, settings, profile=profile).report() for model in models if model in MODELS
    }
    try:
        report["git_revision"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
        report["git_worktree_dirty"] = bool(subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=ROOT, text=True))
    except (OSError, subprocess.SubprocessError):
        report["git_revision"] = None

    # Exclusive creation protects the results and worksheet from an earlier run.
    with (output / "results.jsonl").open("x", encoding="utf-8") as raw, (
        output / "claim-review.csv"
    ).open("x", encoding="utf-8", newline="") as worksheet:
        writer = csv.writer(worksheet)
        writer.writerow(["case", "model", "kind", "claim", "evidence_ids", "supported_by_evidence"])
        for model in models:
            rows = []
            config_metadata = (serving_config_for(model, settings, profile=profile).metadata()
                               if model in MODELS else {})

            stalled = threading.Event()

            def evaluate(pair):
                case, packet = pair
                gold_label = gold[case["id"]]["verdict"]
                if gold_label not in VERDICTS:
                    raise ValueError(f"Invalid gold verdict for {case['id']}.")
                # The expected verdict stays in the result row for scoring.
                # The selected provider receives only the packet.
                row = {"case_id": case["id"], "group": case["group"], "model": model, "expected": gold_label}
                if "family" in gold[case["id"]]:
                    row["family"] = gold[case["id"]]["family"]
                started = time.monotonic()
                peaks = {}
                try:
                    if stalled.is_set():
                        raise InvestigationError("Skipped after vLLM stopped responding.",
                                                 {"failure_reason": "skipped_stalled_engine"})
                    if model == "rules":
                        result = {"decision": rules_baseline(packet),
                                  "metrics": {"elapsed_s": time.monotonic() - started}}
                    else:
                        with (resources() if concurrency == 1 else nullcontext({})) as peaks:
                            result = client.investigate(model, packet)
                        result["metrics"] = {**result.get("metrics", {}), **config_metadata}
                        result["metrics"].update(peaks)
                    row.update(result, predicted=result["decision"]["verdict"])
                except InvestigationError as exc:
                    # A failed reply has no prediction, so the scorer can
                    # distinguish it from a valid "insufficient_evidence".
                    failure_type = "validation" if isinstance(exc, InvalidInvestigationResponse) else "runtime"
                    failure_reason = exc.metrics.get("failure_reason")
                    if profile and profile.provider == "vllm" and failure_reason in {
                        "first_token_timeout", "connection_refused"
                    }:
                        stalled.set()
                    failure_metrics = {"elapsed_s": time.monotonic() - started, **exc.metrics, **peaks}
                    if config_metadata:
                        failure_metrics = {**failure_metrics, **config_metadata}
                        for key in ("model_digest", "quantization", "runtime"):
                            failure_metrics.setdefault(key, None)
                    row.update(error=str(exc), failure_type=failure_type, metrics=failure_metrics)
                    if failure_reason:
                        row["failure_reason"] = failure_reason
                return row

            port = settings.port if profile and profile.provider == "vllm" and model != "rules" else None
            # Only the coordinator writes artifacts. Preserve manifest order under concurrency.
            with (
                (resources() if concurrency > 1 else nullcontext({})) as batch_peaks,
                measure_batch(port) as batch,
                ThreadPoolExecutor(max_workers=concurrency) as pool,
            ):
                for row in pool.map(evaluate, packets):
                    for claim in row.get("decision", {}).get("claims", []):
                        text = claim["text"]
                        # Keep claim text from being interpreted as a formula.
                        # Leave the support column for a human reviewer.
                        safe_text = "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text
                        writer.writerow([row["case_id"], model, claim["kind"], safe_text,
                                         " ".join(claim["evidence_ids"]), ""])
                    raw.write(json.dumps(row) + "\n")
                    raw.flush()
                    rows.append(row)
                    outcome = row.get("predicted") or row.get("failure_reason", "failed")
                    print(f"{model} {row['case_id']}: {outcome}", flush=True)
            # Per-request VRAM is only meaningful for sequential runs.
            summary = summarize(rows)
            skipped = summary["failure_reasons"].get("skipped_stalled_engine", 0)
            summary["batch"] = {**batch_peaks, **batch, "concurrency": concurrency,
                                "skipped_stalled_engine": skipped,
                                "requests_per_s": (len(rows) - skipped) / batch["wall_s"],
                                "valid_results_per_s": summary["valid_responses"] / batch["wall_s"]}
            for key in ("investigation_s", "inference_s", "visible_tpot_s", "inference_first_visible_s"):
                summary[key + "_p95"] = _percentile(
                    [r["metrics"][key] for r in rows if r["metrics"].get(key) is not None], .95)

            rates = [row["metrics"]["effective_tokens_per_second"] for row in rows
                     if row["metrics"].get("effective_tokens_per_second") is not None]
            summary["effective_tokens_per_second_median"] = median(rates) if rates else None
            if model in MODELS:
                summary["serving_config"] = report["serving_configs"][model]
            report["models"][model] = summary
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--models", nargs="+", choices=["rules", *MODELS], default=None)
    parser.add_argument("--split", default="pilot")
    parser.add_argument("--context", type=int, choices=[2048, 3072, 4096])
    parser.add_argument("--output-tokens", type=int, default=None)
    parser.add_argument("--port", type=int)
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--concurrency", type=int, default=1)
    args = parser.parse_args()
    if args.output_tokens is not None and args.output_tokens < 1:
        parser.error("--output-tokens must be positive")
    try:
        if args.profile:
            if any(x is not None for x in (args.port, args.context, args.output_tokens)):
                parser.error("Set context, output tokens and port inside the profile")
            profile = load_profile(args.profile)
            client = create_client(profile)
            models = args.models or [profile.alias]
        else:
            settings = InferenceSettings(context=args.context or 4096,
                                         output_tokens=args.output_tokens or InferenceSettings().output_tokens,
                                         port=args.port or 11434)
            client = VersionedServingAdapter(OllamaClient(settings))
            models = args.models or ["rules", "mist", "qwen-modified"]
        report = run_benchmark(args.manifest, args.labels, args.output_dir, models,
                               client, args.split, concurrency=args.concurrency)
    except (KeyError, TypeError, OSError, ValueError) as error:
        parser.error(str(error))
    for model, result in report["models"].items():
        review_recall = result["per_label"]["review"]["recall"]
        recall_text = f"{review_recall:.1%}" if review_recall is not None else "n/a"
        print(f"{model}: {result['accuracy']:.1%} accuracy, {result['coverage']:.1%} coverage, "
              f"{result['abstention_rate']:.1%} abstained, review recall {recall_text}, "
              f"{result['failures']} failed ({result['validation_failures']} validation)")
    print(f"Report: {args.output_dir / 'summary.json'}")


if __name__ == "__main__":
    main()
