"""Preflight a serving profile and every packet in one benchmark split.

This performs tokenization only; it never calls the generation endpoint. It
reuses the same packet builder and projection rules as the benchmark so the
recorded token counts match the evaluation inputs. Raw packets are not stored.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from noxalyt.paths import ROOT
from noxalyt.serving.providers import create_client, load_profile
from noxalyt.slm.evidence import build_packet


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_packets(manifest_path: Path, split: str):
    """Build only the verified packets selected by the benchmark split."""
    manifest = json.loads(manifest_path.read_text())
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
    packets = []
    for case in selected:
        evidence = json.loads((ROOT / case["evidence_index"]).read_text())
        available = {
            key: value
            for key, value in evidence.items()
            if key not in case.get("omit", [])
        }
        alert_priority = {
            key: case[key]
            for key in ("anchor_event_id", "trigger_event_id", "priority_event_ids")
            if key in case
        }
        packet = build_packet(
            case["evidence_ids"],
            available,
            ROOT,
            web_audit=projection == "web-audit-v1",
            projection=projection if projection != "default" else None,
            priority_ids=case.get("priority_event_ids"),
            alert=alert_priority or None,
        )
        if projection in {"web-audit-v1", "web-audit-v2"} and packet["unavailable_evidence_count"]:
            raise ValueError(f"Unavailable observations in {case['id']}.")
        packets.append((case, packet))
    return manifest, projection, packets


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--split", required=True)
    parser.add_argument("--artifact", type=Path, help="Optional local GGUF path to hash")
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()

    profile = load_profile(args.profile)
    if profile.provider != "vllm":
        parser.error("Packet preflight requires a vllm profile with a tokenizer endpoint.")
    client = create_client(profile)

    artifact_path = args.artifact
    if artifact_path is None and profile.served_model:
        candidate = Path(profile.served_model).expanduser()
        if candidate.is_file():
            artifact_path = candidate
    artifact = {"expected_sha256": profile.artifact_sha256, "actual_sha256": None,
                "verified": None}
    if artifact_path is not None:
        actual = sha256_file(artifact_path)
        artifact["actual_sha256"] = actual
        if profile.artifact_sha256 is not None and actual != profile.artifact_sha256:
            raise SystemExit(
                "Artifact SHA-256 does not match the profile: "
                f"expected {profile.artifact_sha256}, got {actual}"
            )
        artifact["verified"] = (
            profile.artifact_sha256 is not None and actual == profile.artifact_sha256
        )
    elif profile.artifact_sha256 is not None:
        artifact["verified"] = None

    manifest, projection, packets = build_packets(args.manifest, args.split)
    cases = []
    runtime = None
    for case, packet in packets:
        metrics = client.backend.preflight(packet)
        if runtime is None:
            runtime = metrics.get("runtime")
        elif metrics.get("runtime") != runtime:
            raise SystemExit("vLLM runtime version changed during preflight.")
        cases.append({
            "case_id": case["id"],
            "group": case["group"],
            "input_sha256": metrics.get("input_sha256"),
            "prompt_budget_tokens": metrics.get("prompt_budget_tokens"),
            "required_context": metrics.get("required_context"),
            "context_fits": metrics.get("context_fits"),
        })

    all_fit = all(case["context_fits"] is True for case in cases)
    report = {
        "profile": client.describe(profile.alias),
        "profile_sha256": profile.fingerprint,
        "manifest_sha256": sha256_file(args.manifest),
        "split": args.split,
        "projection": projection,
        "runtime": runtime,
        "artifact": artifact,
        "cases": cases,
        "summary": {
            "cases": len(cases),
            "all_fit": all_fit,
            "max_prompt_tokens": max(case["prompt_budget_tokens"] for case in cases),
            "max_required_context": max(case["required_context"] for case in cases),
            "context": profile.context,
            "output_tokens": profile.output_tokens,
        },
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report["summary"], sort_keys=True))
    if not all_fit:
        raise SystemExit("One or more benchmark packets exceed the profile context.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
