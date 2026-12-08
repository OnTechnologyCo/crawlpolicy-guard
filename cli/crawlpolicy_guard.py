#!/usr/bin/env python3
"""CrawlPolicy Guard — Zero-Dependency RFC 9309 robots.txt & llms.txt (v2.1) Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

VALID_ROBOTS_DIRECTIVES = {"user-agent", "disallow", "allow", "sitemap", "crawl-delay", "host"}
AI_BOTS_RE = re.compile(r"\b(GPTBot|OAI-SearchBot|ClaudeBot|anthropic-ai|Google-Extended|CCBot|PerplexityBot|Bytespider|Meta-ExternalAgent|Applebot-Extended)\b", re.IGNORECASE)
SENSITIVE_PATH_RE = re.compile(r"/(admin|wp-admin|internal|private|\.env|\.git|backup|phpmyadmin)\b", re.IGNORECASE)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\((https?://[^)\s]+)\)")


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def audit_policies(robots_txt: Optional[str] = None, llms_txt: Optional[str] = None) -> Dict[str, Any]:
    findings: List[Finding] = []

    if robots_txt is not None:
        lines = robots_txt.splitlines()
        current_agents: List[str] = []
        seen_any_agent = False
        has_sitemap = False
        syntax_errors: List[str] = []
        blocks_all = False
        sensitive_leaks: List[str] = []
        has_ai_bot_rule = False

        for idx, raw in enumerate(lines, start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if ":" not in line:
                syntax_errors.append(f"line {idx} missing ':'")
                continue
            key, val = line.split(":", 1)
            k = key.strip().lower()
            v = val.strip()

            if k not in VALID_ROBOTS_DIRECTIVES:
                syntax_errors.append(f"line {idx} unknown directive '{key.strip()}'")
                continue

            if k == "user-agent":
                seen_any_agent = True
                current_agents.append(v)
                if AI_BOTS_RE.search(v):
                    has_ai_bot_rule = True
            elif k == "sitemap":
                has_sitemap = True
                if not v.lower().startswith("https://"):
                    syntax_errors.append(f"line {idx} Sitemap must be an absolute https:// URL")
            else:
                if not seen_any_agent:
                    syntax_errors.append(f"line {idx} '{key.strip()}' appears before any User-agent")
                if k == "disallow":
                    if v == "/" and any(a == "*" for a in current_agents):
                        blocks_all = True
                    if SENSITIVE_PATH_RE.search(v):
                        sensitive_leaks.append(v)

        if blocks_all:
            findings.append(
                Finding(
                    rule_id="CRAWL-001",
                    severity="CRITICAL",
                    category="RFC 9309 Indexing",
                    message="Wildcard 'User-agent: *' with 'Disallow: /' blocks all search engines and AI search bots.",
                    remediation="Scope 'Disallow: /' to specific unwanted bots rather than 'User-agent: *'.",
                )
            )

        if syntax_errors:
            findings.append(
                Finding(
                    rule_id="CRAWL-002",
                    severity="HIGH",
                    category="RFC 9309 Syntax",
                    message=f"robots.txt syntax error(s): {', '.join(syntax_errors[:4])}.",
                    remediation="Use valid RFC 9309 directives (User-agent, Allow, Disallow, Sitemap) with absolute https:// Sitemap URLs.",
                )
            )

        if not has_sitemap:
            findings.append(
                Finding(
                    rule_id="CRAWL-003",
                    severity="MEDIUM",
                    category="SEO / AEO Discovery",
                    message="robots.txt does not declare a 'Sitemap: https://...' directive.",
                    remediation="Add 'Sitemap: https://yourdomain.com/sitemap.xml' at the bottom of robots.txt.",
                )
            )

        if sensitive_leaks or not has_ai_bot_rule:
            parts = []
            if sensitive_leaks:
                parts.append(f"sensitive path(s) advertised in Disallow: {', '.join(sensitive_leaks[:4])}")
            if not has_ai_bot_rule:
                parts.append("no explicit AI crawler policy (GPTBot, ClaudeBot, Google-Extended, etc.)")
            findings.append(
                Finding(
                    rule_id="CRAWL-004",
                    severity="HIGH",
                    category="AI Crawler Governance",
                    message="AI & security governance gap: " + "; ".join(parts) + ".",
                    remediation="Protect sensitive routes via auth (not robots.txt) and declare explicit Allow/Disallow rules for AI crawlers.",
                )
            )

    if llms_txt is not None:
        text = llms_txt.strip()
        non_empty = [ln.strip() for ln in text.splitlines() if ln.strip()]

        # CRAWL-005: H1 title
        if not non_empty or not non_empty[0].startswith("# "):
            findings.append(
                Finding(
                    rule_id="CRAWL-005",
                    severity="HIGH",
                    category="llms.txt v2.1 Structure",
                    message="llms.txt must begin with an H1 title ('# Site or Project Name').",
                    remediation="Start /llms.txt with a single '# Project Name' heading on line 1.",
                )
            )

        # CRAWL-006: Blockquote summary
        if not any(ln.startswith("> ") for ln in non_empty[:6]):
            findings.append(
                Finding(
                    rule_id="CRAWL-006",
                    severity="MEDIUM",
                    category="llms.txt v2.1 Summary",
                    message="llms.txt is missing a concise '> ' blockquote summary near the top.",
                    remediation="Add a 1-2 sentence '> Summary of your product/docs' blockquote directly below the H1.",
                )
            )

        # CRAWL-007: Sections, Markdown links & HTTPS
        has_h2 = any(ln.startswith("## ") for ln in non_empty)
        links = MD_LINK_RE.findall(text)
        insecure_links = [u for u in links if u.lower().startswith("http://")]
        if not has_h2 or not links or insecure_links:
            reasons = []
            if not has_h2:
                reasons.append("missing '## Section' headings")
            if not links:
                reasons.append("no Markdown '[Title](https://...)' links")
            if insecure_links:
                reasons.append(f"{len(insecure_links)} non-HTTPS http:// link(s)")
            findings.append(
                Finding(
                    rule_id="CRAWL-007",
                    severity="HIGH",
                    category="llms.txt v2.1 Links",
                    message="llms.txt navigation issue: " + ", ".join(reasons) + ".",
                    remediation="Organize curated HTTPS documentation links under '## Docs' / '## API' sections.",
                )
            )

        # CRAWL-008: Context-window bloat (> 12,000 chars)
        if len(text) > 12000:
            findings.append(
                Finding(
                    rule_id="CRAWL-008",
                    severity="MEDIUM",
                    category="Token Efficiency",
                    message=f"llms.txt is {len(text)} characters (exceeds 12,000-char index recommendation).",
                    remediation="Keep /llms.txt concise as a curated index and place full documentation in /llms-full.txt.",
                )
            )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "AEO_READY"
    elif score >= 50:
        grade = "NEEDS_TUNING"
    else:
        grade = "MISCONFIGURED"

    return {
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CrawlPolicy Guard — RFC 9309 robots.txt & llms.txt (v2.1) AI Crawler Auditor"
    )
    parser.add_argument("policy_file", help="Path to JSON bundle ({robotsTxt, llmsTxt})")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.policy_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    report = audit_policies(doc.get("robotsTxt"), doc.get("llmsTxt"))
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"CrawlPolicy Guard — {path.name}")
        print(f"Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: robots.txt (RFC 9309) and llms.txt (v2.1) are AEO-ready.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
