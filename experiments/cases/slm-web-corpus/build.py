"""Materialize the reviewed web corpus from existing normalized local captures."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from noxalyt.paths import ROOT
from noxalyt.slm.evidence import build_packet, verified_record

HERE = Path(__file__).parent
RUNS = ROOT / "data/local/web/runs"
SCENARIOS = {
    "session-fixation": ("session_fixation", ["session_created", "session_user_agent_changed", "login_success",
                         "session_user_agent_changed"], "The session persists across sign-in and client changes."),
    "idor-receipt": ("broken_object_authorization", ["object_access", "login_success", "object_access"],
                     "The same account accesses objects with different recorded owners. The lab adjudicates access."),
    "time-blind": ("timing_based_sql_injection", ["search"] * 12,
                   "The search timings include fast controls and repeated slow requests. Timing alone does not identify the cause."),
    "jwt-confusion": ("token_validation", ["jwt_accepted", "admin_access"],
                      "Token acceptance with a logged algorithm mismatch accompanies a privileged request."),
    "reset-token": ("reset_token_abuse", ["password_reset_requested", "password_reset_used", "login_success",
                     "support_access", "password_reset_requested", "password_reset_used"],
                    "Repeated successful resets and account activity warrant review. Audit logs omit reset secrets."),
    "ssrf-internal": ("ssrf", ["internal_flag_view", "fetch_request"],
                      "A server fetch and internal resource access occur together. Their request IDs differ."),
    "path-traversal": ("path_traversal", ["file_access"],
                       "The lab adjudicates a completed file read. The audit record omits path and response content."),
    "csrf-grant": ("csrf", ["login_success", "csrf_grant"],
                   "A privileged session grants a permission to another account. The audit record omits request origin."),
    "stored-xss": ("stored_xss", ["review_submitted", "xss_report", "login_success", "admin_access", "xss_leak"],
                   "Stored content, moderation, privileged access, and browser data receipt occur in the reviewed window."),
}
GAP_SCENARIOS = {"path-traversal", "csrf-grant"}


def build(output, projection="web-audit-v1"):
    if projection not in {"web-audit-v1", "web-audit-v2"}:
        raise ValueError("unsupported web corpus projection")
    annotations = json.loads((HERE / "annotations.json").read_text())["captures"]
    manifest = {"projection": projection, "cases": []}
    labels = {}

    for run, selection in annotations.items():
        root = RUNS / run
        index_path = root / "normalized/web-evidence.json"
        evidence = json.loads(index_path.read_text())
        indexed = {}
        proxy = defaultdict(list)
        for evidence_id, entry in evidence.items():
            for ref in entry["raw_refs"]:
                path = (ROOT / ref["path"]).resolve()
                if path.parent != root / "raw":
                    continue
                indexed[path.name, ref["line"]] = evidence_id
        app_records = (root / "raw/application.jsonl").read_text().splitlines()
        for line_number, text in enumerate((root / "raw/nginx.jsonl").read_text().splitlines(), 1):
            if evidence_id := indexed.get(("nginx.jsonl", line_number)):
                request_id = json.loads(text).get("request_id")
                if request_id:
                    proxy[request_id].append(evidence_id)

        def app(line_number):
            evidence_id = indexed["application.jsonl", line_number]
            raw = verified_record(evidence[evidence_id], ROOT)
            if raw is None or raw["record"] != app_records[line_number - 1]:
                raise ValueError(f"Unverified application record in {run} at line {line_number}.")
            return evidence_id, json.loads(raw["record"])

        def add(name, family, lines, event_types, verdict, rationale, adjudication=None):
            records = [app(line) for line in lines]
            if [row["event_type"] for _, row in records] != event_types:
                raise ValueError(f"Unexpected application events for {run}/{name}.")
            ids = list(dict.fromkeys(
                item for event_id, row in records
                for item in [event_id, *proxy.get(row.get("request_id"), [])]
            ))
            packet = build_packet(ids, evidence, ROOT, projection=projection)
            if packet["unavailable_evidence_count"] or (
                projection == "web-audit-v1" and len(packet["events"]) != len(ids)
            ):
                raise ValueError(f"Incomplete evidence packet for {run}/{name}.")
            case_id = f"{run}-{name}"
            manifest["cases"].append({
                "id": case_id, "group": run, "split": "lab-replay",
                "evidence_index": str(index_path.relative_to(ROOT)), "evidence_ids": ids,
            })
            labels[case_id] = {"verdict": verdict, "family": family, "rationale": rationale}
            if adjudication:
                labels[case_id]["lab_adjudication"] = adjudication

        for offset, (slug, (family, kinds, rationale)) in enumerate(SCENARIOS.items()):
            marker_id, marker = app(selection["flag_start"] + offset)
            if (marker["event_type"], marker.get("challenge_slug")) != ("flag_submission", slug):
                raise ValueError(f"Unexpected adjudication for {run}/{slug}.")
            status = marker.get("outcome")
            if status not in {"awarded", "already_solved"}:
                raise ValueError(f"No successful lab adjudication for {run}/{slug}.")
            verdict = "insufficient_evidence" if slug in GAP_SCENARIOS else "review"
            add(slug, family, selection[slug], kinds, verdict, rationale, {
                "evidence_id": marker_id, "outcome": status,
                "scope": "new_lab_award" if status == "awarded" else "previously_solved",
            })

        add("routine-sign-in", "authentication_control", [1, 2], ["session_created", "login_success"],
            "routine", "Ordinary sign-in and session creation in the available window.")
        add("normal-search", "search_control", selection["search_control"], ["search"] * 3,
            "routine", "Three fast searches with no similar delay sequence.")
        add("access-denied", "authorization_control", [23, 24], ["jwt_accepted", "permission_denied"],
            "routine", "The privileged operation was denied and the token algorithm matched policy.")
        add("fetch-without-internal-record", "ssrf", selection["ssrf-internal"][1:], ["fetch_request"],
            "insufficient_evidence", "Server fetch observed. The internal resource audit record is outside this packet.")
        add("browser-context-withheld", "stored_xss", selection["stored-xss"][:2],
            ["review_submitted", "xss_report"], "insufficient_evidence",
            "Content storage and moderation are visible. Browser data receipt and privileged activity are outside this packet.")
        add("reset-request-only", "reset_token_abuse", selection["reset-token"][:1], ["password_reset_requested"],
            "insufficient_evidence", "A reset request is visible. Completion and subsequent activity are outside this packet.")

    output.mkdir(parents=True, exist_ok=True)
    for name, data in (("manifest.json", manifest), ("labels.json", labels)):
        (output / name).write_text(json.dumps(data, indent=2) + "\n")
    for key, count in sorted(Counter(item["verdict"] for item in labels.values()).items()):
        print(f"{key}: {count}")
    print(f"{len(labels)} cases from {len(annotations)} captures in {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data/local/slm-web-corpus")
    parser.add_argument("--projection", choices=["web-audit-v1", "web-audit-v2"],
                        default="web-audit-v1")
    args = parser.parse_args()
    build(args.output_dir, args.projection)
