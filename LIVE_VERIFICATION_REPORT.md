# Live Market & Technical Verification Report — CrawlPolicy Guard

- **Cycle:** 85 (2026-12-08 KST)
- **Domain Slug:** `ai-crawler-robots-llmstxt-auditor`
- **Status:** Stage 1 Scaffolding & Core Engine Verified

## 1. Live Browser Verification Sources
Verified via built-in browser (`AGENTCLIHUB_BROWSER_CLI`) on 2026-12-08:
1. **The `/llms.txt` File Specification v2.1** (`https://llmstxt.org/`)
   - Confirmed v2.1 specification for `/llms.txt` (H1 title, blockquote summary, `##` sections with Markdown links) helping coding agents and AI search assistants consume site documentation efficiently.
2. **IETF RFC 9309 — Robots Exclusion Protocol** (`https://datatracker.ietf.org/doc/html/rfc9309`)
   - Confirmed official IETF Standards Track specification governing `User-agent`, `Allow`, `Disallow`, and crawler access control for search engines and AI bots (`GPTBot`, `ClaudeBot`, `Google-Extended`, `CCBot`).

## 2. Product Positioning & 8 RFC 9309 + `llms.txt` v2.1 Rules
**CrawlPolicy Guard** is a zero-dependency Python CLI + 100% client-side auditor for `robots.txt` and `/llms.txt` governance:
- `CRAWL-001` (CRITICAL): `User-agent: *` with `Disallow: /` accidental site-wide de-indexing
- `CRAWL-002` (HIGH): Malformed `robots.txt` syntax (orphan directives, typos, or non-HTTPS `Sitemap:`)
- `CRAWL-003` (MEDIUM): Missing `Sitemap: https://...` directive
- `CRAWL-004` (HIGH): Missing explicit AI crawler policy (`GPTBot`/`ClaudeBot`/`Google-Extended`) or sensitive `/admin`/`/.env` path leaks in `Disallow:`
- `CRAWL-005` (HIGH): `llms.txt` missing mandatory `# H1` title
- `CRAWL-006` (MEDIUM): `llms.txt` missing `>` summary blockquote
- `CRAWL-007` (HIGH): `llms.txt` missing `##` sections / Markdown links or containing insecure `http://` links
- `CRAWL-008` (MEDIUM): `llms.txt` context-window bloat (`> 12,000` chars; move full dumps to `/llms-full.txt`)

## 3. Zero-Cost Online Distribution & Monetization Path
- **Free Open-Core Distribution (Cycle 86):** GitHub Public Repo (`OnTechnologyCo/crawlpolicy-guard`), GitHub Release ZIP, and 100% client-side GitHub Pages `robots.txt` + `llms.txt` Auditor.
- **Monetization:** Open-core freemium (GitHub Sponsors / Gumroad Pro AEO Pack: automated `/llms.txt` + `/llms-full.txt` docs generator, multi-domain CI/CD drift monitor, and AI-bot preset templates for Cloudflare/Nginx/Vercel).
