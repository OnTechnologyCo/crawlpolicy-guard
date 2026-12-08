(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };
  const VALID_DIRECTIVES = new Set(["user-agent", "disallow", "allow", "sitemap", "crawl-delay", "host"]);
  const AI_BOTS_RE = /\b(GPTBot|OAI-SearchBot|ClaudeBot|anthropic-ai|Google-Extended|CCBot|PerplexityBot|Bytespider|Meta-ExternalAgent|Applebot-Extended)\b/i;
  const SENSITIVE_PATH_RE = /\/(admin|wp-admin|internal|private|\.env|\.git|backup|phpmyadmin)\b/i;
  const MD_LINK_RE = /\[[^\]]+\]\((https?:\/\/[^)\s]+)\)/g;

  const BROKEN_ROBOTS = [
    "Disalow: /oops",
    "User-agent: *",
    "Disallow: /",
    "Disallow: /admin"
  ].join("\n");

  const BROKEN_LLMS = [
    "Acme Docs without H1",
    "- [Insecure Docs](http://acme.example/docs)"
  ].join("\n");

  const COMPLIANT_ROBOTS = [
    "User-agent: *",
    "Allow: /",
    "",
    "User-agent: GPTBot",
    "Allow: /docs/",
    "",
    "User-agent: ClaudeBot",
    "Allow: /docs/",
    "",
    "Sitemap: https://acme.example/sitemap.xml"
  ].join("\n");

  const COMPLIANT_LLMS = [
    "# Acme Developer Platform",
    "",
    "> Fast, zero-config edge APIs and SDKs for modern SaaS teams.",
    "",
    "## Documentation",
    "- [Quickstart Guide](https://acme.example/docs/quickstart.md): Deploy your first API in 60 seconds",
    "- [Pricing & Limits](https://acme.example/docs/pricing.md): Usage-based tiers and rate limits"
  ].join("\n");

  function auditPolicies(robotsTxt, llmsTxt) {
    const findings = [];

    const rLines = String(robotsTxt || "").split(/\r?\n/);
    const currentAgents = [];
    let seenAnyAgent = false;
    let hasSitemap = false;
    const syntaxErrors = [];
    let blocksAll = false;
    const sensitiveLeaks = [];
    let hasAiBotRule = false;

    rLines.forEach(function (raw, i) {
      const idx = i + 1;
      const line = raw.split("#")[0].trim();
      if (!line) return;
      const colon = line.indexOf(":");
      if (colon < 0) {
        syntaxErrors.push("line " + idx + " missing ':'");
        return;
      }
      const keyRaw = line.slice(0, colon).trim();
      const k = keyRaw.toLowerCase();
      const v = line.slice(colon + 1).trim();

      if (!VALID_DIRECTIVES.has(k)) {
        syntaxErrors.push("line " + idx + " unknown directive '" + keyRaw + "'");
        return;
      }

      if (k === "user-agent") {
        seenAnyAgent = true;
        currentAgents.push(v);
        if (AI_BOTS_RE.test(v)) hasAiBotRule = true;
      } else if (k === "sitemap") {
        hasSitemap = true;
        if (!v.toLowerCase().startsWith("https://")) {
          syntaxErrors.push("line " + idx + " Sitemap must be an absolute https:// URL");
        }
      } else {
        if (!seenAnyAgent) {
          syntaxErrors.push("line " + idx + " '" + keyRaw + "' appears before any User-agent");
        }
        if (k === "disallow") {
          if (v === "/" && currentAgents.includes("*")) blocksAll = true;
          if (SENSITIVE_PATH_RE.test(v)) sensitiveLeaks.push(v);
        }
      }
    });

    if (blocksAll) {
      findings.push({
        rule_id: "CRAWL-001",
        severity: "CRITICAL",
        category: "RFC 9309 Indexing",
        message: "Wildcard 'User-agent: *' with 'Disallow: /' blocks all search engines and AI search bots.",
        remediation: "Scope 'Disallow: /' to specific unwanted bots rather than 'User-agent: *'."
      });
    }
    if (syntaxErrors.length > 0) {
      findings.push({
        rule_id: "CRAWL-002",
        severity: "HIGH",
        category: "RFC 9309 Syntax",
        message: "robots.txt syntax error(s): " + syntaxErrors.slice(0, 4).join(", ") + ".",
        remediation: "Use valid RFC 9309 directives with absolute https:// Sitemap URLs."
      });
    }
    if (!hasSitemap) {
      findings.push({
        rule_id: "CRAWL-003",
        severity: "MEDIUM",
        category: "SEO / AEO Discovery",
        message: "robots.txt does not declare a 'Sitemap: https://...' directive.",
        remediation: "Add 'Sitemap: https://yourdomain.com/sitemap.xml' at the bottom of robots.txt."
      });
    }
    if (sensitiveLeaks.length > 0 || !hasAiBotRule) {
      const parts = [];
      if (sensitiveLeaks.length > 0) parts.push("sensitive path(s) advertised in Disallow: " + sensitiveLeaks.slice(0, 4).join(", "));
      if (!hasAiBotRule) parts.push("no explicit AI crawler policy (GPTBot, ClaudeBot, Google-Extended)");
      findings.push({
        rule_id: "CRAWL-004",
        severity: "HIGH",
        category: "AI Crawler Governance",
        message: "AI & security governance gap: " + parts.join("; ") + ".",
        remediation: "Protect sensitive routes via auth and declare explicit Allow/Disallow rules for AI crawlers."
      });
    }

    const text = String(llmsTxt || "").trim();
    const nonEmpty = text.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);

    if (nonEmpty.length === 0 || !nonEmpty[0].startsWith("# ")) {
      findings.push({
        rule_id: "CRAWL-005",
        severity: "HIGH",
        category: "llms.txt v2.1 Structure",
        message: "llms.txt must begin with an H1 title ('# Site or Project Name').",
        remediation: "Start /llms.txt with a single '# Project Name' heading on line 1."
      });
    }
    if (!nonEmpty.slice(0, 6).some(function (l) { return l.startsWith("> "); })) {
      findings.push({
        rule_id: "CRAWL-006",
        severity: "MEDIUM",
        category: "llms.txt v2.1 Summary",
        message: "llms.txt is missing a concise '> ' blockquote summary near the top.",
        remediation: "Add a 1-2 sentence '> Summary' blockquote directly below the H1."
      });
    }

    const hasH2 = nonEmpty.some(function (l) { return l.startsWith("## "); });
    const links = [];
    let match;
    MD_LINK_RE.lastIndex = 0;
    while ((match = MD_LINK_RE.exec(text)) !== null) {
      links.push(match[1]);
    }
    const insecureLinks = links.filter(function (u) { return u.toLowerCase().startsWith("http://"); });
    if (!hasH2 || links.length === 0 || insecureLinks.length > 0) {
      const reasons = [];
      if (!hasH2) reasons.push("missing '## Section' headings");
      if (links.length === 0) reasons.push("no Markdown '[Title](https://...)' links");
      if (insecureLinks.length > 0) reasons.push(insecureLinks.length + " non-HTTPS http:// link(s)");
      findings.push({
        rule_id: "CRAWL-007",
        severity: "HIGH",
        category: "llms.txt v2.1 Links",
        message: "llms.txt navigation issue: " + reasons.join(", ") + ".",
        remediation: "Organize curated HTTPS documentation links under '## Docs' / '## API' sections."
      });
    }
    if (text.length > 12000) {
      findings.push({
        rule_id: "CRAWL-008",
        severity: "MEDIUM",
        category: "Token Efficiency",
        message: "llms.txt is " + text.length + " characters (exceeds 12,000-char index recommendation).",
        remediation: "Keep /llms.txt concise as an index and place full docs in /llms-full.txt."
      });
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "AEO_READY" : score >= 50 ? "NEEDS_TUNING" : "MISCONFIGURED";

    return { llmsLength: text.length, score: score, grade: grade, findings: findings };
  }

  function renderAudit() {
    const robots = document.getElementById("robotsInput").value;
    const llms = document.getElementById("llmsInput").value;
    const report = auditPolicies(robots, llms);

    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    meta.textContent = "llms.txt size: " + report.llmsLength + " chars";
    banner.className = "score-banner " + (report.grade === "AEO_READY" ? "pass" : report.grade === "NEEDS_TUNING" ? "warn" : "fail");
    banner.textContent = "Crawl & AEO Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 RFC 9309 robots.txt & llms.txt v2.1 checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const rInput = document.getElementById("robotsInput");
    const lInput = document.getElementById("llmsInput");

    document.getElementById("auditBtn").addEventListener("click", renderAudit);
    document.getElementById("loadBrokenBtn").addEventListener("click", function () {
      rInput.value = BROKEN_ROBOTS;
      lInput.value = BROKEN_LLMS;
      renderAudit();
    });
    document.getElementById("loadCompliantBtn").addEventListener("click", function () {
      rInput.value = COMPLIANT_ROBOTS;
      lInput.value = COMPLIANT_LLMS;
      renderAudit();
    });

    rInput.value = BROKEN_ROBOTS;
    lInput.value = BROKEN_LLMS;
    renderAudit();
  });
})();
