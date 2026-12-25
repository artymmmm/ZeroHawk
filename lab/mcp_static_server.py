#!/usr/bin/env python3
"""MCP stdio server: whitelisted static-analysis tools for pipeline agents.

Runs inside the cvehunt-static container (lab/Dockerfile.static). The
stage-1 tool lane stays orchestrator-owned and agent-free
(scripts/tool_prepass.py); these tools exist for the INTERACTIVE work the
craft playbook already prescribes: targeted and variant scans by the
analyst and patcher (root-cause pattern -> all occurrences), spot
falsification checks by triage.

Safety shape:
- paths are resolved under /ws only (workspace mounted read-only),
- reports are written under /out only (the run's tools/agent dir),
- every CLI runs with a fixed flag template -- no shell, no caller
  supplied flags beyond whitelisted parameters,
- the container is disposable; the semgrep registry configs need
  network (documented in lab/README.md).
"""
import re
import shutil
import subprocess
import time
from pathlib import Path

from mcp.server.fastmcp import FastMCP

WS = Path("/ws")
OUT = Path("/out")
mcp = FastMCP("static-tools")

_PRESET = re.compile(r"^(auto|(p|r)/[\w./-]+)$")
_IDENT = re.compile(r"^[\w,*.-]+$")


def _resolve(path: str) -> Path:
    q = (WS / path.lstrip("/")).resolve()
    if q != WS and WS not in q.parents:
        raise ValueError(f"path escapes workspace: {path}")
    return q


def _run_report(cmd: list, label: str, ext: str) -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    rpt = OUT / f"{label}-{int(time.time())}.{ext}"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        rpt.write_text(proc.stdout or "")
        return {"tool": label, "exit": proc.returncode, "report": str(rpt),
                "stderr_tail": (proc.stderr or "")[-600:]}
    except subprocess.TimeoutExpired:
        return {"tool": label, "exit": -1, "report": str(rpt), "error": "timeout 1800s"}
    except FileNotFoundError:
        return {"tool": label, "exit": -1, "error": "binary not installed in this image"}


@mcp.tool()
def tool_status() -> dict:
    """Availability of every static tool in this container."""
    tools = ["semgrep", "ruff", "golangci-lint", "cppcheck", "clang-tidy",
             "pmd", "phpstan", "eslint"]
    return {b: (shutil.which(b) or "missing") for b in tools}


@mcp.tool()
def semgrep_scan(path: str, config: str = "p/security-audit") -> dict:
    """Semgrep over a workspace path. config: 'auto' or a registry preset
    (p/security-audit, p/secrets, r/<local-rules-file>). JSON report to /out."""
    if not _PRESET.match(config):
        raise ValueError(f"config not allowed: {config}")
    return _run_report(["semgrep", "--config", config, "--json", "--quiet",
                        str(_resolve(path))], "semgrep", "json")


@mcp.tool()
def cppcheck_scan(path: str) -> dict:
    """cppcheck (warning, portability tiers) over a C/C++ path. XML report."""
    return _run_report(["cppcheck", "--enable=warning,portability",
                        "--inline-suppr", "--xml", "--xml-version=2",
                        str(_resolve(path))], "cppcheck", "xml")


@mcp.tool()
def clang_tidy_check(path: str, checks: str = "clang-analyzer-*,security-*,cert-*") -> dict:
    """clang-tidy on a SINGLE C/C++ file (compile-db-less mode). Text report."""
    if not _IDENT.match(checks):
        raise ValueError(f"checks not allowed: {checks}")
    f = _resolve(path)
    if not f.is_file():
        raise ValueError("clang-tidy needs a single file")
    return _run_report(["clang-tidy", f"--checks={checks}", str(f), "--"],
                       "clang-tidy", "txt")


@mcp.tool()
def ruff_check(path: str, select: str = "S") -> dict:
    """ruff check over a Python path. select: comma-separated rule codes
    (S = bandit-class security rules). JSON report."""
    if not _IDENT.match(select):
        raise ValueError(f"select not allowed: {select}")
    return _run_report(["ruff", "check", f"--select={select}",
                        "--output-format=json", str(_resolve(path))], "ruff", "json")


@mcp.tool()
def golangci_run(path: str) -> dict:
    """golangci-lint (with gosec) over a Go module root. JSON report.
    The module must be compatible with the container Go toolchain."""
    return _run_report(["golangci-lint", "run", "--out-format=json",
                        str(_resolve(path))], "golangci-lint", "json")


@mcp.tool()
def pmd_check(path: str, language: str = "java") -> dict:
    """pmd security ruleset over a Java path. JSON report."""
    if language != "java":
        raise ValueError("only the java ruleset ships in this image")
    return _run_report(["pmd", "check", "-d", str(_resolve(path)),
                        "-R", f"category/{language}/security.xml",
                        "-f", "json"], "pmd", "json")


@mcp.tool()
def phpstan_analyse(path: str, level: str = "5") -> dict:
    """phpstan over a PHP path. level: 0-9 or max. JSON report."""
    if not re.match(r"^(max|[0-9])$", level):
        raise ValueError(f"level not allowed: {level}")
    return _run_report(["phpstan", "analyse", str(_resolve(path)),
                        f"--level={level}", "--error-format=json",
                        "--no-progress"], "phpstan", "json")


@mcp.tool()
def eslint_lint(path: str) -> dict:
    """eslint over a JS/TS path (recommended + security config). JSON report."""
    return _run_report(["eslint", "--config", "recommended", "-f", "json",
                        str(_resolve(path))], "eslint", "json")


if __name__ == "__main__":
    mcp.run()
