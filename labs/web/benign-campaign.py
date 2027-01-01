"""Drive a fresh Market capture through ordinary signed-in storefront traffic.

The traffic is a reproducible benign control for the web detection and triage
benchmarks. It never prints credentials, response bodies, or raw payloads.

Run against a freshly started Market capture:

    python3 labs/web/benign-campaign.py --report /tmp/opencode/market-benign.json
"""

import argparse
from collections import Counter
import json
import sys

from labclient import Browser


class BenignCampaign:
    def __init__(self, base):
        self.base = base
        self.stages = []
        self.requests = 0

    def browser(self, user_agent):
        return Browser(base=self.base, user_agent=user_agent)

    def record(self, result, counts, expected=200):
        counts[result.status] += 1
        self.requests += 1
        if result.status != expected:
            raise AssertionError(f"unexpected HTTP {result.status}")
        return result

    def login(self, username, counts):
        browser = self.browser(f"benign-{username}")
        result = browser.login(username)
        self.record(result, counts)
        if "Sign out" not in result.body:
            raise AssertionError(f"{username} login did not reach the storefront")
        return browser

    def run_stage(self, name, function):
        before = self.requests
        stage = {"name": name}
        try:
            details = function() or {}
            stage.update({"ok": True, "details": details})
        except Exception as error:
            stage.update({"ok": False, "error": f"{type(error).__name__}: {error}"})
        stage["requests"] = self.requests - before
        self.stages.append(stage)
        return stage

    def stage_public_pages(self):
        counts = Counter()
        browser = self.browser("benign-public")
        self.record(browser.get("/healthz"), counts)
        self.record(browser.get("/login"), counts)
        self.record(browser.get("/forgot-password"), counts)
        return {"statuses": dict(sorted(counts.items()))}

    def stage_team_a_storefront(self):
        counts = Counter()
        browser = self.login("team-a", counts)
        self.record(browser.get("/"), counts)
        for query in ("decoder", "lantern", "anchor"):
            self.record(browser.get("/search?q=" + query), counts)
        self.record(browser.get("/product/1"), counts)
        self.record(browser.get("/orders"), counts)
        self.record(browser.get("/orders/1001"), counts)
        self.record(browser.get("/api/orders/1001"), counts)
        self.record(browser.get("/challenges"), counts)
        self.record(browser.get("/scoreboard"), counts)
        return {"statuses": dict(sorted(counts.items()))}

    def stage_support_notes(self):
        counts = Counter()
        browser = self.login("support", counts)
        self.record(browser.get("/support/notes"), counts)
        return {"statuses": dict(sorted(counts.items()))}

    def run(self):
        stages = [
            ("public_pages", self.stage_public_pages),
            ("team_a_storefront", self.stage_team_a_storefront),
            ("support_notes", self.stage_support_notes),
        ]
        for name, function in stages:
            self.run_stage(name, function)
        return {
            "ok": all(stage["ok"] for stage in self.stages),
            "base": self.base,
            "total_requests": self.requests,
            "stages": self.stages,
        }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--base", help="Market lab base URL (default: http://127.0.0.1:8080)")
    parser.add_argument("--report", help="write the JSON summary to this path")
    args = parser.parse_args()
    report = BenignCampaign(args.base or "http://127.0.0.1:8080").run()
    text = json.dumps(report, indent=2)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as output:
            output.write(text + "\n")
    print(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
