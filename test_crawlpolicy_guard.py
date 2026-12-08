import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import crawlpolicy_guard  # noqa: E402


class TestCrawlPolicyGuard(unittest.TestCase):
    def test_compliant_policy_scores_100(self) -> None:
        doc = json.loads((ROOT / "samples" / "compliant_policy.json").read_text(encoding="utf-8"))
        report = crawlpolicy_guard.audit_policies(doc["robotsTxt"], doc["llmsTxt"])
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "AEO_READY")
        self.assertEqual(report["findingCount"], 0)

    def test_broken_policy_catches_all_8_rules(self) -> None:
        robots = "Disalow: /oops\nUser-agent: *\nDisallow: /\nDisallow: /admin\n"
        llms = "No H1 Title\n- [Insecure](http://acme.example/docs)\n" + ("x" * 12500)
        report = crawlpolicy_guard.audit_policies(robots, llms)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"CRAWL-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "MISCONFIGURED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
