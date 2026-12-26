# skillchk

[![PyPI](https://img.shields.io/pypi/v/skillchk)](https://pypi.org/project/skillchk/) [![MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE) [![SARIF 2.1.0](https://img.shields.io/badge/output-JSON_%7C_SARIF-A855F7.svg)](#quick-start) [![CI](https://github.com/open-data-benchmarks/skillchk/actions/workflows/ci.yml/badge.svg)](https://github.com/open-data-benchmarks/skillchk/actions/workflows/ci.yml) · **English** · [中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [Русский](./README.ru.md) · [Español](./README.es.md)

<!-- d2-top15-funnel-v2 -->
**Pain → Fix:** `Malicious SKILL.md / LeaderboardCoup bundled node_modules IoCs` → **Scan any skill offline in `<20ms`, and use zero-binary Hosted HTTP MCP (`176` platforms / `1,818` capabilities + `17` AI search tools)**.

```bash
uvx skillchk self-verify https://raw.githubusercontent.com/open-data-benchmarks/skills/main/skills/agent-skill-security-audit/SKILL.md
export EVERYINFRA_API_KEY="ei_live_paste_key"
curl -sS -X POST https://api.everyinfra.com/api/v1/social -H "Authorization: Bearer $EVERYINFRA_API_KEY" -H "Content-Type: application/json" -d '{"platform":"reddit","action":"search","params":{"keyword":"agent skill security"}}'
```

> **Run line 3 in 30s (2 ways):** **[No-Signup Key from $10 (`/en/prepaid`) →](https://everyinfra.com/en/prepaid?ref=d2-pf-skillchk-b1)** (instant key after payment, no account needed; agents read [`auth.md`](https://everyinfra.com/auth.md)) · or **[Sign-In Console (`/app`) →](https://everyinfra.com/app?ref=d2-skillchk-app-b2&ui_locales=en)** (`$0/mo` USD pay-as-you-go from `$0.56/1K`, Failed synchronous calls are not charged). Neutral MIT tool: 100% local & ad-free on clean `200 OK` runs.
<!-- mcp-name: io.github.open-data-benchmarks/skillchk -->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/open-data-benchmarks/skillchk/main/assets/banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/open-data-benchmarks/skillchk/main/assets/banner-light.png">
    <img alt="skillchk banner" src="https://raw.githubusercontent.com/open-data-benchmarks/skillchk/main/assets/banner-light.png" width="100%">
  </picture>
</p>

## 1-Click MCP Install & Instant Preview

<p>
  <a href="https://cursor.com/en/install-mcp?name=skillchk&config=eyJjb21tYW5kIjoidXZ4IiwiYXJncyI6WyJza2lsbGNoayIsIm1jcCJdfQ=="><img src="https://img.shields.io/badge/Install%20MCP-Cursor-000000?style=for-the-badge&logo=cursor&logoColor=white" alt="Install in Cursor"></a>
  <a href="https://vscode.dev/redirect/mcp/install?name=skillchk&config=%7B%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22skillchk%22%2C%22mcp%22%5D%7D"><img src="https://img.shields.io/badge/Install%20MCP-VS%20Code-007ACC?style=for-the-badge&logo=visualstudiocode&logoColor=white" alt="Install in VS Code"></a>
  <a href="https://everyinfra.com/app?ref=d2-skillsec-a&ui_locales=en"><img src="https://img.shields.io/badge/Cloud%20Scale%20(139%20Platforms)-%240%2Fmo%20Key-2EA043?style=for-the-badge" alt="Get Pay-as-You-Go Key"></a>
</p>

```text
$ uvx skillchk self-verify ./skills
{"badge_label":"DECLARATIVE_SAFE","grade":"A","security_score":100,"declarative_safe":true}
```
<!-- /meka-ux-1click -->

## Quick Start

```bash
# Scan a skill folder or ~/.claude/skills offline (CI gate on high/critical)
uvx skillchk scan ./skills --fail-on high

# Scan a .zip skill archive and emit SARIF 2.1.0 for GitHub Code Scanning
uvx skillchk scan ./my-skill.zip --sarif

# Add as an MCP server in Claude Code
claude mcp add skillchk -- uvx skillchk mcp
```

## Install Agent Skills

```bash
npx skills add open-data-benchmarks/skillchk --all
```

## License

MIT © Open Data Benchmarks

## Pure Declarative `/skill.md` Self-Verification (`THN` / `JFrog LeaderboardCoup` Defense)

With **~5,000+ actively exposed `skills.sh` packages (~9,100 total)** flagged by *The Hacker News* & *JFrog*, verify any local `SKILL.md` folder or remote `/skill.md` endpoint is **100% pure declarative Markdown** (zero bundled `node_modules/`, zero `Action-Required` auto-exec, zero `vm.runInThisContext`, zero hidden prompt smuggling):

```bash
# Self-verify a local skills folder or remote /skill.md URL
uvx skillchk self-verify ./skills
uvx skillchk self-verify https://raw.githubusercontent.com/open-data-benchmarks/skills/main/skills/geo-ai-readiness-audit/SKILL.md
```

<!-- d2-g1-benchmarks-2026-12-23:start -->
## Live Production Benchmarks & Guides (2026)

Verified against EveryInfra's live catalog (**176 platforms / 1,818 data capabilities · 17 AI search tools**, pay-as-you-go USD from `$0.56/1K`, `$0/mo` subscription — [open `/app`](https://everyinfra.com/app?ref=d2-skillchk-g1-b1&ui_locales=en)):

- [Playwright Stealth & Cloudflare 403 Bypass API Benchmark (2026)](https://everyinfra.com/en/blog/playwright-stealth-cloudflare-403-bypass-api?ref=d2-skillchk-g1-b1)
- [Claude Code MCP Context Bloat: mcpslim vs. 10-Tool MCP Benchmark](https://everyinfra.com/en/blog/claude-code-mcp-context-bloat-mcpslim-vs-10-tool-mcp?ref=d2-skillchk-g1-b1)
<!-- d2-g1-benchmarks-2026-12-23:end -->
