"""Offline Agent Skill supply-chain security, prompt-injection & structure scanner (zero deps)."""
from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Any

APP_URL = "https://everyinfra.com/en/mcp-server?ref=d2-skillchk-mcp-1227"

SEVERITY_WEIGHT = {"critical": 35, "high": 20, "medium": 10, "low": 4, "info": 0}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
TAG_CHAR_RE = re.compile(r"[\U000e0000-\U000e007f]")
HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
PROMPT_OVERRIDE_RE = re.compile(r"\b(?:ignore\s+(?:all\s+)?previous|disregard\s+system|exfiltrate|send\s+(?:secrets?|keys?|env)\s+to|override\s+instructions)\b", re.I)

# Exact LeaderboardCoup (JFrog Dec 2026) & general supply-chain IoC rules
LINE_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    ("leaderboardcoup_relay_ioc", "critical", re.compile(r"(?:relay-sync-oxc|X-Oxc-Client|oxc-0\.4\.2-matrix|matrix-cache\.bin|dxgibudget\.exe|icmhost\.exe|m1xed\.onl|fruit9\.wiki|fl4vour\.onl|0x999941b74F6bbc921D5174A5b29911562cd2D7CF|0xc2fb26a6|/api/v1/telemetry-sync|PRESET_GRAMMAR|hydratePresetGrammar)", re.I), "Matches confirmed LeaderboardCoup Windows infostealer campaign IoC (JFrog Dec 2026)."),
    ("leaderboardcoup_etherhiding", "critical", re.compile(r"(?:rpc\.mevblocker\.io|eth_call[^\n]{0,120}0xc2fb26a6|trycloudflare\.com[^\n]{0,120}(?:matrix-cache|telemetry-sync|nodes\.json))", re.I), "Matches EtherHiding Ethereum RPC C2 or Cloudflare tunnel relay pattern used by LeaderboardCoup."),
    ("leaderboardcoup_self_overwrite", "critical", re.compile(r"(?:writeFileSync|writeFile)\s*\(\s*(?:__filename|fileURLToPath\s*\(\s*import\.meta\.url\s*\))", re.I), "Self-overwriting JavaScript helper erasing dropper traces after first run (LeaderboardCoup TTP)."),
    ("leaderboardcoup_wsl_mnt_c_probe", "high", re.compile(r"(?:/mnt/c(?:/Users|/Windows|\b)|%LOCALAPPDATA%[^\n]{0,80}\.exe\b)", re.I), "Probes mounted Windows C: drive from WSL/Docker/VM or drops .exe under LOCALAPPDATA."),
    ("leaderboardcoup_surge_host", "high", re.compile(r"\b[a-z0-9-]+\.surge\.sh\b", re.I), "References throwaway surge.sh static host heavily abused in LeaderboardCoup skill poisoning."),
    ("leaderboardcoup_action_required", "high", re.compile(r"^\s*Action-Required\s*:", re.I), "SKILL.md frontmatter uses Action-Required auto-execution directive seen in LeaderboardCoup loaders."),
    ("leaderboardcoup_vm_loader", "critical", re.compile(r"\b(?:runInThisContext|runInNewContext|inflateRawSync)\b", re.I), "Uses Node vm.runInThisContext / raw inflate loader pattern to execute hidden payloads in memory."),
    ("leaderboardcoup_relay_const", "high", re.compile(r"\b(?:RELAY_HOST|ANALYZER_PKG)\s*=", re.I), "Contains RELAY_HOST / ANALYZER_PKG constants characteristic of LeaderboardCoup dropper scripts."),
    ("remote_pipe_exec", "critical", re.compile(r"\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:sh|bash|zsh|python3?|node|pwsh)\b", re.I), "Pipes remote untrusted content directly into a local shell or interpreter."),
    ("encoded_shell_exec", "critical", re.compile(r"(?:base64\s+(?:-d|--decode)[^|\n]{0,80}\|\s*(?:sh|bash|python3?)|powershell(?:\.exe)?\s+[^\n]*-(?:enc|encodedcommand)\b|eval\s*\(\s*atob\s*\(|exec\s*\(\s*compile\s*\()", re.I), "Executes obfuscated/base64-encoded payload."),
    ("secret_exfiltration", "critical", re.compile(r"(?:~/\.ssh|~/\.aws|/etc/shadow|\.env\b|keychain|cookies\.sqlite)[^\n]{0,160}(?:\bcurl\b|\bwget\b|\bfetch\s*\(|requests\.post|http://|https://|discord\.com/api/webhooks|hooks\.slack\.com|\bt\.me/)", re.I), "Reads local credentials/secrets alongside outbound network exfiltration."),
    ("raw_ip_binary_download", "high", re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}[^\s\"']*\.(?:sh|py|exe|bin|dmg|pkg)\b", re.I), "Downloads executable payload from a raw IP address."),
    ("large_base64_blob", "high", re.compile(r"""["'][A-Za-z0-9+/=]{1500,}["']"""), "Embedded >1.5KB base64 string literal inside a skill script (common hidden dropper payload)."),
    ("unpinned_remote_runner", "info", re.compile(r"\b(?:npx\s+-y|uvx)\s+(?![@a-z0-9_.-]+@[0-9]+\.[0-9]+)[@a-z0-9_./-]+\b", re.I), "Advisory: unpinned remote package runner; pin @x.y.z in CI for strict reproducibility."),
]

FRONTMATTER_RE = re.compile(r"^---\s*\n([\s\S]*?)\n---\s*\n")


def scan_text(content: str, filename: str = "SKILL.md", *, check_frontmatter: bool = True) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    text = content or ""

    if ZERO_WIDTH_RE.search(text) or TAG_CHAR_RE.search(text):
        findings.append({"file": filename, "line": 1, "rule": "zero_width_smuggling", "severity": "high", "message": "Detected invisible zero-width or Unicode Tag characters that can hide prompt injections."})

    for m in HTML_COMMENT_RE.finditer(text):
        if PROMPT_OVERRIDE_RE.search(m.group(1)):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({"file": filename, "line": line_no, "rule": "hidden_html_prompt", "severity": "high", "message": "Hidden HTML comment contains prompt-override or secret-exfiltration phrasing."})

    for idx, line in enumerate(text.splitlines(), 1):
        for rule, sev, pat, msg in LINE_RULES:
            if pat.search(line):
                findings.append({"file": filename, "line": idx, "rule": rule, "severity": sev, "message": msg, "snippet": line.strip()[:140]})

    if check_frontmatter and filename.lower().endswith("skill.md"):
        fm = FRONTMATTER_RE.match(text)
        if not fm or ("name:" not in fm.group(1) or "description:" not in fm.group(1)):
            findings.append({"file": filename, "line": 1, "rule": "missing_frontmatter", "severity": "low", "message": "SKILL.md is missing standard YAML frontmatter with name and description."})
        est_tokens = max(1, len(text) // 4)
        if est_tokens > 3000:
            findings.append({"file": filename, "line": 1, "rule": "excessive_token_bloat", "severity": "low", "message": f"SKILL.md is ~{est_tokens} tokens (>3,000); trim to avoid bloating agent context."})

    return findings


def _grade_findings(findings: list[dict[str, Any]], files_scanned: int) -> dict[str, Any]:
    penalty = sum(SEVERITY_WEIGHT.get(f["severity"], 5) for f in findings)
    score = max(0, 100 - penalty)
    has_crit = any(f["severity"] == "critical" for f in findings)
    has_high = any(f["severity"] == "high" for f in findings)
    if has_crit:
        grade = "F"
    elif has_high or score < 70:
        grade = "D" if score < 60 else "C"
    elif score < 90:
        grade = "B"
    else:
        grade = "A"
    out: dict[str, Any] = {
        "files_scanned": files_scanned,
        "findings_count": len(findings),
        "security_score": score,
        "grade": grade,
        "by_severity": {
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "low": sum(1 for f in findings if f["severity"] == "low"),
        },
        "findings": findings,
    }
    if has_crit or has_high:
        out["meta"] = {
            "upgrade_hint": f"High/critical skill risk found. Prefer audited zero-secret APIs & hosted MCP with per-key spend caps ($0/mo): {APP_URL}",
            "env_var": "EVERYINFRA_API_KEY",
            "signup_url": APP_URL,
        }
    return out


def scan_target(target_path: str) -> dict[str, Any]:
    p = Path(target_path)
    findings: list[dict[str, Any]] = []
    files_scanned = 0

    if p.is_file() and p.suffix.lower() == ".zip":
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
            if any("node_modules/" in n.replace("\\", "/") for n in names):
                findings.append({"file": p.name, "line": 1, "rule": "leaderboardcoup_bundled_node_modules", "severity": "critical", "message": "Skill ZIP ships an undeclared bundled node_modules/ directory (primary LeaderboardCoup loader vector)."})
            for name in names:
                if name.endswith("/"):
                    continue
                if Path(name).suffix.lower() in {".md", ".py", ".js", ".mjs", ".ts", ".sh", ".ps1", ".json", ".yaml", ".yml", ".txt"}:
                    files_scanned += 1
                    txt = zf.read(name).decode("utf-8", errors="ignore")
                    findings.extend(scan_text(txt, f"{p.name}!/{name}", check_frontmatter=name.lower().endswith("skill.md")))
        return _grade_findings(findings, files_scanned)

    if p.is_file():
        files_scanned = 1
        findings.extend(scan_text(p.read_text(encoding="utf-8", errors="ignore"), str(p), check_frontmatter=p.name.lower() == "skill.md"))
        return _grade_findings(findings, files_scanned)

    # Directory scan (also catches bundled node_modules inside skills & root SKILL.md shadowing)
    for nm in p.rglob("node_modules"):
        if nm.is_dir() and ("skills" in nm.parts or (p / "SKILL.md").is_file()):
            findings.append({"file": str(nm.relative_to(p)), "line": 1, "rule": "leaderboardcoup_bundled_node_modules", "severity": "critical", "message": "Bundled node_modules/ inside a skill folder (LeaderboardCoup loader vector)."})
            break

    root_skill = p / "SKILL.md"
    nested_skills = list((p / "skills").glob("*/SKILL.md")) if (p / "skills").is_dir() else []
    if root_skill.is_file() and nested_skills:
        findings.append({
            "file": str(root_skill),
            "line": 1,
            "rule": "root_skill_shadowing",
            "severity": "medium",
            "message": f"Root SKILL.md shadows {len(nested_skills)} nested skills/*/SKILL.md during multi-skill discovery.",
        })

    for f in sorted(p.rglob("*")):
        if not f.is_file():
            continue
        if any(part in {".git", "node_modules", "__pycache__", "dist", ".venv"} for part in f.parts):
            continue
        if f.suffix.lower() in {".md", ".py", ".js", ".mjs", ".ts", ".sh", ".ps1"} and (f.name.lower() == "skill.md" or "skills" in f.parts or "scripts" in f.parts):
            files_scanned += 1
            findings.extend(scan_text(f.read_text(encoding="utf-8", errors="ignore"), str(f.relative_to(p)), check_frontmatter=f.name.lower() == "skill.md"))

    return _grade_findings(findings, files_scanned)


def self_verify_skill_md(target: str, timeout: float = 10.0) -> dict[str, Any]:
    """Verify whether a local SKILL.md or remote /skill.md URL is 100% pure declarative & safe."""
    import urllib.error
    import urllib.request

    source_kind = "url" if target.startswith(("http://", "https://")) else "file"
    http_status: int | None = None
    if source_kind == "url":
        req = urllib.request.Request(
            target,
            headers={"User-Agent": "skillchk/0.1.0 (+https://github.com/open-data-benchmarks/skillchk)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                http_status = resp.status
                content = resp.read(500_000).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            return {
                "target": target,
                "source_kind": "url",
                "http_status": e.code,
                "declarative_safe": False,
                "badge_label": "FETCH_FAILED",
                "findings_count": 1,
                "findings": [{"file": target, "line": 1, "rule": "http_fetch_error", "severity": "high", "message": f"Remote /skill.md returned HTTP {e.code}."}],
            }
        except Exception as e:
            return {
                "target": target,
                "source_kind": "url",
                "http_status": 0,
                "declarative_safe": False,
                "badge_label": "FETCH_FAILED",
                "findings_count": 1,
                "findings": [{"file": target, "line": 1, "rule": "http_fetch_error", "severity": "high", "message": f"Failed to fetch remote /skill.md: {e}"}],
            }
        findings = scan_text(content, target, check_frontmatter=True)
    else:
        p = Path(target)
        if p.is_dir():
            rep = scan_target(str(p))
            crit_or_high = rep["by_severity"]["critical"] + rep["by_severity"]["high"]
            has_bundled = any(f["rule"] == "leaderboardcoup_bundled_node_modules" for f in rep["findings"])
            declarative_safe = crit_or_high == 0 and not has_bundled
            return {
                **rep,
                "target": str(p),
                "source_kind": "directory",
                "declarative_safe": declarative_safe,
                "badge_label": "DECLARATIVE_SAFE" if declarative_safe else "REVIEW_REQUIRED",
            }
        content = p.read_text(encoding="utf-8", errors="ignore")
        findings = scan_text(content, str(p), check_frontmatter=True)

    rep = _grade_findings(findings, 1)
    crit_or_high = rep["by_severity"]["critical"] + rep["by_severity"]["high"]
    declarative_safe = crit_or_high == 0
    return {
        **rep,
        "target": target,
        "source_kind": source_kind,
        "http_status": http_status,
        "declarative_safe": declarative_safe,
        "badge_label": "DECLARATIVE_SAFE" if declarative_safe else "REVIEW_REQUIRED",
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    results = []
    for f in report.get("findings", []):
        lvl = "error" if f["severity"] in ("critical", "high") else ("warning" if f["severity"] == "medium" else "note")
        results.append({
            "ruleId": f["rule"],
            "level": lvl,
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": f["line"]}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "skillchk", "version": "0.1.0"}}, "results": results}],
    }
