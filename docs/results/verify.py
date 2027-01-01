"""Recompute the report's classification tables using only the published CSVs."""

from collections import Counter, defaultdict
import csv
from math import isclose
from pathlib import Path
from statistics import mean

HERE = Path(__file__).resolve().parent
LABELS = ("routine", "review", "insufficient_evidence")


def read(name):
    with (HERE / name).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def check(row, field, value):
    actual = row[field]
    if actual == "" and value is None:
        return
    if actual == "" or value is None or not isclose(float(actual), value):
        raise ValueError((row["run"], row["model"], row.get("family"), field, actual, value))


def verify_scores(row, requests):
    family = "family" in row
    counts = Counter((r["expected"], r["verdict"]) for r in requests)
    n = len(requests)
    failed = sum(counts[label, "failed"] for label in LABELS)
    valid = n - failed
    abstained = sum(counts[label, LABELS[2]] for label in LABELS)
    correct = sum(counts[label, label] for label in LABELS)
    check(row, "cases", n)
    check(row, "valid_responses" if family else "valid", valid)
    check(row, "failures" if family else "failure_count", failed)
    check(row, "answered", valid - abstained)
    check(row, "abstentions", abstained)
    check(row, "correct", correct)
    check(row, "coverage", (valid - abstained) / n)
    check(row, "abstention_rate", abstained / n)
    check(row, "failure_rate", failed / n)
    check(row, "accuracy", correct / n)
    check(row, "accuracy_on_valid_responses", correct / valid if valid else None)
    scores = []
    for label in LABELS:
        for result in (*LABELS, "failed"):
            check(row, f"confusion_{label}_{result}", counts[label, result])
        support = sum(r["expected"] == label for r in requests)
        predicted = sum(r["verdict"] == label for r in requests)
        hits = counts[label, label]
        prefix = ("per_label_" if family else "") + label
        check(row, prefix + "_support", support)
        check(row, prefix + "_precision", hits / predicted if predicted else 0)
        check(row, prefix + "_recall", hits / support if support else None)
        score = 2 * hits / (support + predicted) if support else None
        check(row, prefix + "_f1", score)
        if support:
            scores.append(score)
    check(row, "macro_f1_supported_labels" if family else "macro_f1", mean(scores))


def main():
    requests = read("requests.csv")
    for name, keys in (("../benchmark-matrix.csv", ("run", "model")),
                       ("families.csv", ("run", "model", "family"))):
        groups = defaultdict(list)
        selected = [r for r in requests if "family" not in keys or r["family"]]
        for request in selected:
            groups[tuple(request[k] for k in keys)].append(request)
        results = read(name)
        for row in results:
            verify_scores(row, groups.pop(tuple(row[k] for k in keys)))
        if groups:
            raise ValueError(f"Missing results for {list(groups)}")
        print(f"Verified {len(results)} rows in {name} against {len(selected)} assignments.")


if __name__ == "__main__":
    main()
