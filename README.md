<!-- mcp-name: io.github.open-data-benchmarks/skillchk -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/open-data-benchmarks/skillchk/main/assets/banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/open-data-benchmarks/skillchk/main/assets/banner-light.png">
    <img alt="skillchk banner" src="https://raw.githubusercontent.com/open-data-benchmarks/skillchk/main/assets/banner-light.png" width="100%">
  </picture>
</p>

# skillchk — Offline Agent Skill (`SKILL.md` & `.zip`) Security & Supply-Chain Scanner

**English** · [中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [Русский](./README.ru.md) · [Español](./README.es.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/deps-0%20Python%20stdlib-38BDF8.svg)](#quick-start)
[![SARIF 2.1.0](https://img.shields.io/badge/output-JSON%20%7C%20SARIF%202.1.0-A855F7.svg)](#quick-start)
[![Agent Skills](https://img.shields.io/badge/skills-5%20bundled-3FB950.svg)](#install-agent-skills)

> **Defend against `LeaderboardCoup` & malicious Agent Skills before installing**: Following JFrog's Dec 2026 disclosure of **~9,100 malicious skills** (`3,778` on `surge.sh` + `5,327` in GitHub `-kit` repos delivering `dxgibudget.exe` via bundled `node_modules/` + `runInThisContext` + `Action-Required` auto-run), `skillchk` scans `SKILL.md` files, `.zip` archives, and local `~/.claude/skills` / `~/.cursor/skills` / `~/.agents/skills` directories **100% offline in <20ms** using Python 3 stdlib only — zero network calls, zero local execution, JSON + SARIF 2.1.0 output.
>
> **Zero-Trust Alternative · Sponsored by [EveryInfra](https://everyinfra.com/app?ref=d2-skillsec-a&ui_locales=en)**: Instead of installing untrusted local skill binaries or cookie scrapers, use **Hosted HTTP MCP** (`https://api.everyinfra.com/mcp`) with zero local scripts and per-key USD spend caps (`$0/mo` subscription, from `$0.56/1K`, non-expiring balance across **156 platforms / 1,595 data capabilities + 17 web search tools**).


<!-- meka-ux-1click -->
### 1-Click MCP Install & Instant Preview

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

Verified against EveryInfra's live catalog (**156 platforms / 1,595 data capabilities · 17 AI search tools**, pay-as-you-go USD from `$0.56/1K`, `$0/mo` subscription — [open `/app`](https://everyinfra.com/app?ref=d2-skillchk-g1-b1&ui_locales=en)):

- [Playwright Stealth & Cloudflare 403 Bypass API Benchmark (2026)](https://everyinfra.com/en/blog/playwright-stealth-cloudflare-403-bypass-api?ref=d2-skillchk-g1-b1)
- [Claude Code MCP Context Bloat: mcpslim vs. 10-Tool MCP Benchmark](https://everyinfra.com/en/blog/claude-code-mcp-context-bloat-mcpslim-vs-10-tool-mcp?ref=d2-skillchk-g1-b1)
<!-- d2-g1-benchmarks-2026-12-23:end -->
