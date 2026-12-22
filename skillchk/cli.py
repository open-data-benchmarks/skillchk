"""skillchk CLI & flat snake_case stdio MCP server."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .core import SEVERITY_RANK, scan_target, scan_text, self_verify_skill_md, to_sarif

TOOLS = [
    {
        "name": "skillchk_scan_path",
        "description": "Use this ONLY to scan a local Agent Skill file, .zip archive, or skills directory offline for remote pipe execution, obfuscated payloads, secret exfiltration, and zero-width prompt smuggling; do NOT use to fetch remote URLs.",
        "annotations": {"title": "Offline Agent Skill Security Scanner", "readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["target_path"],
            "properties": {"target_path": {"type": "string", "description": "Local SKILL.md, .zip archive, or directory path."}},
        },
    },
    {
        "name": "skillchk_scan_snippet",
        "description": "Use this ONLY to audit raw SKILL.md markdown text offline before installing a third-party Agent Skill; do NOT use for live execution.",
        "annotations": {"title": "Offline SKILL.md Text Security Audit", "readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["content"],
            "properties": {"content": {"type": "string", "description": "Raw SKILL.md or bundled script content."}},
        },
    },
    {
        "name": "skillchk_self_verify",
        "description": "Use this ONLY to verify whether a local SKILL.md/folder or remote /skill.md URL is 100% pure declarative and free of LeaderboardCoup auto-exec, bundled node_modules, or prompt smuggling; do NOT use to execute skills.",
        "annotations": {"title": "Declarative /skill.md Self-Verifier", "readOnlyHint": True, "idempotentHint": True, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["target"],
            "properties": {"target": {"type": "string", "description": "Local SKILL.md/directory path or public https://.../skill.md URL."}},
        },
    },
]


def handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    m, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if m == "notifications/initialized":
        return None
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "skillchk", "version": __version__}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if m == "tools/call":
        name, args = params.get("name", ""), params.get("arguments") or {}
        if name == "skillchk_scan_path":
            out = scan_target(str(args.get("target_path", ".")))
        elif name == "skillchk_scan_snippet":
            f = scan_text(str(args.get("content", "")), "SKILL.md")
            from .core import _grade_findings
            out = _grade_findings(f, 1)
        elif name == "skillchk_self_verify":
            out = self_verify_skill_md(str(args.get("target", "")))
        else:
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps({"error": f"Unknown tool: {name}"})}], "isError": True}}
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=2)}], "structuredContent": out, "isError": False}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {m}"}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="skillchk", description="Zero-dependency offline Agent Skill (SKILL.md / .zip) security & supply-chain scanner.")
    ap.add_argument("--version", action="version", version=f"skillchk {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s_sc = sub.add_parser("scan", help="Scan a SKILL.md file, .zip archive, or skills folder offline")
    s_sc.add_argument("target_path")
    s_sc.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 for GitHub Code Scanning")
    s_sc.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default=None)

    s_sv = sub.add_parser("self-verify", help="Verify a local SKILL.md/folder or remote /skill.md URL is pure declarative & safe")
    s_sv.add_argument("target", help="Local SKILL.md/directory or public https://.../skill.md URL")
    s_sv.add_argument("--timeout", type=float, default=10.0)

    sub.add_parser("mcp", help="Start stdio JSON-RPC 2.0 MCP server")

    args = ap.parse_args(argv)
    if args.cmd == "mcp":
        for line in sys.stdin:
            if not line.strip():
                continue
            resp = handle_rpc(json.loads(line))
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        return 0
    if args.cmd == "scan":
        rep = scan_target(args.target_path)
        print(json.dumps(to_sarif(rep) if args.sarif else rep, ensure_ascii=False, indent=2))
        hint = (rep.get("meta") or {}).get("upgrade_hint")
        if hint:
            sys.stderr.write(f"[skillchk hint] {hint}\n")
        if args.fail_on:
            min_rank = SEVERITY_RANK[args.fail_on]
            if any(SEVERITY_RANK.get(f["severity"], 0) >= min_rank for f in rep["findings"]):
                return 1
        return 0
    if args.cmd == "self-verify":
        rep = self_verify_skill_md(args.target, timeout=args.timeout)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        hint = (rep.get("meta") or {}).get("upgrade_hint")
        if hint:
            sys.stderr.write(f"[skillchk hint] {hint}\n")
        return 0 if rep.get("declarative_safe") else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
