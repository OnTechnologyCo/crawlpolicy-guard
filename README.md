# CrawlPolicy Guard

**Zero-Dependency IETF RFC 9309 `robots.txt` & `llms.txt` (v2.1) AI Crawler & AEO Governance Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/crawlpolicy-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/crawlpolicy-guard/releases/tag/v1.0.0

## Why CrawlPolicy Guard?
Websites now manage both search indexing (RFC 9309 `robots.txt`) and AI agent/LLM visibility (`GPTBot`, `ClaudeBot`, `Google-Extended`, `/llms.txt` v2.1). `crawlpolicy-guard` catches accidental `Disallow: /` de-indexing, malformed directives, sensitive admin path leaks, and broken `/llms.txt` indexes in milliseconds with zero dependencies.

## 8 RFC 9309 & `llms.txt` v2.1 Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `CRAWL-001` | CRITICAL | RFC 9309 Indexing | Wildcard `User-agent: *` with `Disallow: /` |
| `CRAWL-002` | HIGH | RFC 9309 Syntax | Unknown directives, orphan rules, or non-HTTPS `Sitemap:` |
| `CRAWL-003` | MEDIUM | SEO / AEO Discovery | Missing `Sitemap: https://...` directive |
| `CRAWL-004` | HIGH | AI Crawler Governance | Missing AI bot rules (`GPTBot`/`ClaudeBot`) or `/admin` leaks in `Disallow:` |
| `CRAWL-005` | HIGH | `llms.txt` Structure | Missing mandatory `# H1` title on line 1 |
| `CRAWL-006` | MEDIUM | `llms.txt` Summary | Missing `>` blockquote summary near top |
| `CRAWL-007` | HIGH | `llms.txt` Links | Missing `##` sections / Markdown links or insecure `http://` URLs |
| `CRAWL-008` | MEDIUM | Token Efficiency | `llms.txt` bloat (`> 12,000` chars; move dumps to `/llms-full.txt`) |

## Quickstart (CLI)
```bash
python cli/crawlpolicy_guard.py samples/compliant_policy.json
python cli/crawlpolicy_guard.py samples/broken_policy.json --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
