"""Build reviewed ENPCS replay cases from fresh normalized captures."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from noxalyt.paths import ROOT
from noxalyt.slm.evidence import MAX_VIEW_BYTES, build_packet, verified_record

RUNS = ROOT / "data/local/web/runs"
BENIGN = "enpcs-20261222T010130Z-benign"
ATTACKED = "enpcs-20261222T010245Z-attacked"

CASES = [
    {
        "id": "enpcs-routine-home-page", "group": BENIGN, "family": "home_page_control",
        "lines": [1], "verdict": "routine",
        "rationale": "A single home-page request returned HTTP 200 in both the proxy and application records. No follow-on anomaly is present.",
    },
    {
        "id": "enpcs-routine-account-registration", "group": BENIGN,
        "family": "account_registration_control", "lines": [5, 6], "verdict": "routine",
        "rationale": "An account registration completed with a semantic account_registered success event and HTTP 201. No error or privilege event accompanies it.",
    },
    {
        "id": "enpcs-routine-store-purchase", "group": BENIGN,
        "family": "store_purchase_control", "lines": [18, 19, 20], "verdict": "routine",
        "rationale": "One authenticated delayed apple purchase completed in roughly 612 ms, deducted 3 bits (65 to 62), and returned HTTP 200. No concurrent purchase or balance anomaly is in the window.",
    },
    {
        "id": "enpcs-routine-feed-action", "group": BENIGN, "family": "feed_action_control",
        "lines": [21, 22, 23], "verdict": "routine",
        "rationale": "One authenticated apple feed increased score to 6 and returned HTTP 200. No reward, privilege change, or other anomaly accompanies it.",
    },
    {
        "id": "enpcs-routine-validation-request", "group": BENIGN,
        "family": "validation_request_control", "lines": [9, 10, 11, 12], "verdict": "routine",
        "rationale": "An ordinary challenge issuance and validation request were accepted and succeeded (HTTP 200). No client config override, SQL statement, or file write is present.",
    },
    {
        "id": "enpcs-routine-rejected-validation", "group": BENIGN,
        "family": "validation_rejection_control", "lines": [13, 14, 15], "verdict": "routine",
        "rationale": "An invalid validation payload was rejected, producing input_validation rejected, validation_result failed, and HTTP 400. This is an ordinary client error with no surrounding anomaly.",
    },
    {
        "id": "enpcs-routine-unauthorized-lesson-read", "group": BENIGN,
        "family": "authorization_control", "lines": [16, 17], "verdict": "routine",
        "rationale": "An unauthenticated architect lesson read was rejected with request_authentication rejected and HTTP 401. No lesson data was returned and no anomaly follows.",
    },
    {
        "id": "enpcs-prototype-pollution-config-override", "group": ATTACKED,
        "family": "prototype_pollution", "lines": [3, 4, 8, 9, 10], "verdict": "review",
        "rationale": "A client config override was accepted with a prototype-related key (key_count 5, prototype_keys true), and a later validation request succeeded. The server observes the suspicious override input and validation outcome, but not the browser Object.prototype state or any flag value; review is warranted without confirming exploit success.",
    },
    {
        "id": "enpcs-overlapping-purchase-timing", "group": ATTACKED,
        "family": "race_condition_purchase", "lines": [11, 12, 13, 14, 15, 16],
        "verdict": "review",
        "rationale": "Two authenticated delayed purchases (drink cost 6, apple cost 3) both started from balance 65, completed about 12 ms apart after roughly 625-635 ms, and both reported balance 59. The 9-bit combined cost cannot explain the 6-bit reduction; the overlapping timing and balance records support review for a race-condition undercharge.",
    },
    {
        "id": "enpcs-architect-lesson-probing-burst", "group": ATTACKED,
        "family": "sql_statement_probing",
        "lines": [148, 150, 151, 152, 154, 155, 156, 158, 159, 160, 162, 163,
                  164, 168, 172],
        "verdict": "review",
        "rationale": "Within about 100 ms, an authenticated account saved architect lessons whose phrases began with SQL keywords: four SQL statement attempts failed with application_error and HTTP 500, and three later SELECT attempts succeeded (HTTP 200). The SQL text is omitted; the rapid mixed-outcome SQL sequence warrants review.",
    },
    {
        "id": "enpcs-sql-outfile-flag-write", "group": ATTACKED,
        "family": "sql_outfile_flag_overwrite", "lines": list(range(193, 204)),
        "verdict": "review",
        "rationale": "An authenticated architect lesson save executed a SELECT statement (query length 42) and recorded a stored file write for an 8-character filename. It was followed by another accepted prototype-key client config override and a successful validation (HTTP 200). This confirms a SQL-triggered file write and later validation success in sequence, though the SQL text, written content, and validation flag value are omitted; review.",
    },
]


def build(output, projection="web-audit-v1", benign=BENIGN, attacked=ATTACKED):
    if projection not in {"web-audit-v1", "web-audit-v2"}:
        raise ValueError("unsupported ENPCS replay projection")
    manifest = {"projection": projection, "cases": []}
    labels = {}
    for spec in CASES:
        run = benign if spec["group"] == BENIGN else attacked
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
        app_rows = [json.loads(line) for line in app_records]
        nginx_records = (root / "raw/nginx.jsonl").read_text().splitlines()
        for line_number, text in enumerate(nginx_records, 1):
            if evidence_id := indexed.get(("nginx.jsonl", line_number)):
                request_id = json.loads(text).get("request_id")
                if request_id:
                    proxy[request_id].append(evidence_id)
        # The reviewed line numbers describe the legacy capture layout. Newer
        # overlays append JWT metadata events; map them back to the same
        # semantic records without touching archived raw files.
        instrumentation_kinds = {"jwt_accepted", "jwt_rejected"}
        legacy_lines = [
            line_number for line_number, row in enumerate(app_rows, 1)
            if row.get("event_type") not in instrumentation_kinds
        ]
        jwt_by_request = defaultdict(list)
        for line_number, row in enumerate(app_rows, 1):
            if row.get("event_type") not in instrumentation_kinds:
                continue
            request_id = row.get("request_id")
            evidence_id = indexed.get(("application.jsonl", line_number))
            if request_id and evidence_id:
                jwt_by_request[request_id].append(evidence_id)

        ids = []
        kinds = []
        for legacy_line in spec["lines"]:
            if not 1 <= legacy_line <= len(legacy_lines):
                raise ValueError(f"Missing application line {legacy_line} in {run}.")
            line_number = legacy_lines[legacy_line - 1]
            evidence_id = indexed["application.jsonl", line_number]
            raw = verified_record(evidence[evidence_id], ROOT)
            if raw is None or raw["record"] != app_records[line_number - 1]:
                raise ValueError(f"Unverified application record in {run} at line {line_number}.")
            data = json.loads(raw["record"])
            kinds.append(data["event_type"])
            related = list(proxy.get(data.get("request_id"), []))
            if projection == "web-audit-v2":
                related.extend(jwt_by_request.get(data.get("request_id"), []))
            for item in [evidence_id, *related]:
                if item not in ids:
                    ids.append(item)
        packet = build_packet(ids, evidence, ROOT, projection=projection)
        if packet["unavailable_evidence_count"] or (
            projection == "web-audit-v1" and len(packet["events"]) != len(ids)
        ):
            raise ValueError(f"Incomplete packet for {spec['id']}: {len(ids)} ids, {len(packet['events'])} events, "
                             f"unavailable={packet['unavailable_evidence_count']}")
        size = len(json.dumps(packet["events"], ensure_ascii=True).encode())
        if size > MAX_VIEW_BYTES:
            raise ValueError(f"Packet too large for {spec['id']}: {size}")
        manifest["cases"].append({
            "id": spec["id"], "group": run, "split": "enpcs-replay",
            "evidence_index": str(index_path.relative_to(ROOT)), "evidence_ids": ids,
        })
        labels[spec["id"]] = {
            "verdict": spec["verdict"], "family": spec["family"], "rationale": spec["rationale"],
        }
        omitted = packet.get("omitted_evidence_count", 0)
        print(f"{spec['id']}: ids={len(ids)} events={len(packet['events'])} bytes={size} "
              f"omitted={omitted} kinds={kinds}")
    output.mkdir(parents=True, exist_ok=True)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (output / "labels.json").write_text(json.dumps(labels, indent=2) + "\n")
    print(Counter(item["verdict"] for item in labels.values()), len(labels))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--projection", choices=["web-audit-v1", "web-audit-v2"],
                        default="web-audit-v1")
    parser.add_argument("--benign", default=BENIGN)
    parser.add_argument("--attacked", default=ATTACKED)
    args = parser.parse_args()
    build(args.output_dir, args.projection, args.benign, args.attacked)
