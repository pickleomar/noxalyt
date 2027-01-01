"""Build reviewed Market black-box triage cases from fresh normalized captures."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from noxalyt.paths import ROOT
from noxalyt.slm.evidence import MAX_VIEW_BYTES, build_packet, verified_record

HERE = Path(__file__).parent
RUNS = ROOT / "data/local/web/runs"


def build(output, projection="web-audit-v2", annotations_path=HERE / "annotations.json"):
    if projection != "web-audit-v2":
        raise ValueError("fresh Market black-box corpus requires web-audit-v2")
    spec = json.loads(annotations_path.read_text(encoding="utf-8"))
    if spec.get("lab") != "market":
        raise ValueError("annotations must describe the Market lab")
    runs = spec.get("runs") or {}
    cases = spec.get("cases") or []
    manifest = {"projection": projection, "lab": "market", "scope": spec.get("scope"), "cases": []}
    labels = {}
    caches = {}
    seen_ids = set()

    def prepare(run_key):
        if run_key not in runs:
            raise ValueError(f"unknown run key: {run_key!r}")
        if run_key in caches:
            return caches[run_key]
        run_id = runs[run_key]["run"]
        root = RUNS / run_id
        index_path = root / "normalized/web-evidence.json"
        evidence = json.loads(index_path.read_text(encoding="utf-8"))
        indexed = {}
        proxy = defaultdict(list)
        for evidence_id, entry in evidence.items():
            for ref in entry["raw_refs"]:
                path = (ROOT / ref["path"]).resolve()
                if path.parent != root / "raw":
                    continue
                indexed[path.name, ref["line"]] = evidence_id
        app_records = (root / "raw/application.jsonl").read_text(encoding="utf-8").splitlines()
        for line_number, text in enumerate(
            (root / "raw/nginx.jsonl").read_text(encoding="utf-8").splitlines(), 1
        ):
            if evidence_id := indexed.get(("nginx.jsonl", line_number)):
                request_id = json.loads(text).get("request_id")
                if request_id:
                    proxy[request_id].append(evidence_id)
        cache = {
            "run_id": run_id, "root": root, "index_path": index_path,
            "evidence": evidence, "indexed": indexed, "proxy": proxy,
            "app_records": app_records,
        }
        caches[run_key] = cache
        return cache

    for case in cases:
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id or case_id in seen_ids:
            raise ValueError("case IDs must be unique nonempty strings")
        seen_ids.add(case_id)
        run_key = case.get("run")
        cache = prepare(run_key)
        run_id = cache["run_id"]
        evidence = cache["evidence"]
        indexed = cache["indexed"]
        proxy = cache["proxy"]
        app_records = cache["app_records"]
        lines = case.get("lines")
        event_types = case.get("event_types")
        if (not isinstance(lines, list) or not lines
                or any(type(line) is not int for line in lines)
                or len(set(lines)) != len(lines)):
            raise ValueError(f"invalid application lines for {case_id}")
        if (not isinstance(event_types, list) or len(event_types) != len(lines)
                or any(not isinstance(item, str) for item in event_types)):
            raise ValueError(f"event_types must align with lines for {case_id}")
        verdict = case.get("verdict")
        if verdict not in {"review", "routine", "insufficient_evidence"}:
            raise ValueError(f"invalid verdict for {case_id}")
        family = case.get("family")
        rationale = case.get("rationale")
        if not isinstance(family, str) or not family or not isinstance(rationale, str) or not rationale:
            raise ValueError(f"case requires family and rationale: {case_id}")
        ids = []
        kinds = []
        for line_number, expected_kind in zip(lines, event_types):
            key = ("application.jsonl", line_number)
            evidence_id = indexed.get(key)
            if evidence_id is None:
                raise ValueError(f"missing evidence id for {run_id}:{line_number}")
            raw = verified_record(evidence[evidence_id], ROOT)
            if raw is None or raw["record"] != app_records[line_number - 1]:
                raise ValueError(f"unverified application record in {run_id} at line {line_number}")
            data = json.loads(raw["record"])
            if data.get("event_type") != expected_kind:
                raise ValueError(f"unexpected event type for {run_id}:{line_number} ({case_id})")
            kinds.append(data["event_type"])
            related = proxy.get(data.get("request_id"), [])
            for item in [evidence_id, *related]:
                if item not in ids:
                    ids.append(item)
        packet = build_packet(ids, evidence, ROOT, projection=projection)
        if packet["unavailable_evidence_count"]:
            raise ValueError(f"incomplete packet for {case_id}: unavailable evidence")
        if packet.get("omitted_evidence_count", 0):
            raise ValueError(f"reviewed packet would omit evidence for {case_id}")
        size = len(json.dumps(packet["events"], ensure_ascii=True).encode())
        if size > MAX_VIEW_BYTES:
            raise ValueError(f"packet too large for {case_id}: {size}")
        manifest["cases"].append({
            "id": case_id, "group": run_id, "split": "market-blackbox-replay",
            "evidence_index": str(cache["index_path"].relative_to(ROOT)), "evidence_ids": ids,
        })
        labels[case_id] = {
            "verdict": verdict, "family": family, "rationale": rationale,
        }
        print(f"{case_id}: run={run_id} ids={len(ids)} events={len(packet['events'])} "
              f"bytes={size} kinds={kinds[:4]}{'...' if len(kinds) > 4 else ''}")
    output.mkdir(parents=True, exist_ok=True)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (output / "labels.json").write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")
    print(dict(Counter(item["verdict"] for item in labels.values())), len(labels))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--projection", choices=["web-audit-v2"], default="web-audit-v2")
    args = parser.parse_args()
    build(args.output_dir, args.projection)
