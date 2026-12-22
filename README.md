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
> **Zero-Trust Alternative · Sponsored by [EveryInfra](https://everyinfra.com/app?ref=d2-skillsec-a)**: Instead of installing untrusted local skill binaries or cookie scrapers, use **Hosted HTTP MCP** (`https://api.everyinfra.com/mcp`) with zero local scripts and per-key USD spend caps (`$0/mo` subscription, from `$0.56/1K`, non-expiring balance across **139 platforms / 1,151 capabilities + 17 web search tools**).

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
