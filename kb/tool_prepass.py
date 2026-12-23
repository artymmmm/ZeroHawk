#!/usr/bin/env python3
"""Tool pre-pass: deterministic linters/type-checkers per stack, run ONCE at intake.

Usage: python3 kb/tool_prepass.py <target-path> <run-dir>

Output:
  RUN_DIR/tools/<tool>-report.<fmt>   raw tool report, untouched
  RUN_DIR/tools/status.jsonl          one line per tool attempt:
      {"tool","stack","status":"ran|failed|not-installed|skipped",
       "findings":N,"seconds":T,"cmd":"...","notes":"..."}

Rules (kb/stack-profiles.md "Tool pre-pass", ARCHITECTURE.md §2.4):
- tool output is a candidate signal and a falsification aid, NEVER a verdict;
- a partial/failed/not-installed run means UNKNOWN coverage, not a clean file;
- the pre-pass never blocks the pipeline: this script always exits 0.
Tools missing on the host may be installed into the lab container instead —
the status line records it either way.
"""

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

TIMEOUT = 300


def which(tool):
    return shutil.which(tool)


def version(tool):
    try:
        out = subprocess.run([tool, "--version"], capture_output=True, text=True, timeout=30)
        return (out.stdout or out.stderr).strip().splitlines()[0][:120]
    except Exception:
        return "unknown"


def run(cmd, cwd):
    start = time.time()
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT)
    return proc, round(time.time() - start, 1)


def status_line(out, tool, stack, status, findings, seconds, cmd, notes=""):
    out.append(json.dumps({
        "tool": tool, "stack": stack, "status": status, "findings": findings,
        "seconds": seconds, "cmd": " ".join(cmd), "notes": notes,
    }, ensure_ascii=False))


def prepass_python(target, run_dir, out):
    if not any((target / m).exists() for m in ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")):
        return
    tool, stack = "ruff", "python"
    binary = which(tool)
    if not binary:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install ruff or run inside the lab container")
        return
    report = run_dir / "tools" / "ruff-report.json"
    cmd = [binary, "check", ".", "--output-format", "json", "--no-cache"]
    try:
        proc, secs = run(cmd, target)
        report.write_text(proc.stdout or "[]")
        try:
            findings = len(json.loads(proc.stdout or "[]"))
        except json.JSONDecodeError:
            findings = -1
        status_line(out, tool, stack, "ran" if proc.returncode == 0 else "failed",
                    findings, secs, cmd, (proc.stderr or "")[-300:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def prepass_js(target, run_dir, out):
    if not (target / "package.json").exists():
        return
    tool, stack = "eslint", "javascript"
    binary = which(tool)
    if not binary:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install eslint (project devDependencies) or run inside the lab container")
        return
    report = run_dir / "tools" / "eslint-report.json"
    cmd = [binary, ".", "--format", "json"]
    try:
        proc, secs = run(cmd, target)
        findings = -1
        try:
            findings = sum(len(f.get("messages", [])) for f in json.loads(proc.stdout or "[]"))
        except json.JSONDecodeError:
            pass
        report.write_text(proc.stdout or "[]")
        status_line(out, tool, stack, "ran" if proc.returncode == 0 else "failed",
                    findings, secs, cmd, (proc.stderr or "")[-300:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def prepass_php(target, run_dir, out):
    if not (target / "composer.json").exists():
        return
    tool, stack = "phpstan", "php"
    binary = which(tool)
    if not binary:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install phpstan (vendor/bin/phpstan via composer) or run inside the lab container")
        return
    report = run_dir / "tools" / "phpstan-report.json"
    # project config (phpstan.neon) when present, otherwise a conservative default level
    cmd = [binary, "analyse", "--no-progress", "--output-format=json"]
    if not any((target / f).exists() for f in ("phpstan.neon", "phpstan.neon.dist")):
        cmd += ["--level=2"]
    cmd += ["."]
    try:
        proc, secs = run(cmd, target)
        findings = -1
        try:
            findings = json.loads(proc.stdout or "{}").get("totals", {}).get("file_errors", -1)
        except json.JSONDecodeError:
            pass
        report.write_text(proc.stdout or "{}")
        status_line(out, tool, stack, "ran" if proc.returncode == 0 else "failed",
                    findings, secs, cmd, (proc.stderr or "")[-300:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def prepass_java(target, run_dir, out):
    if not any((target / m).exists() for m in ("pom.xml", "build.gradle", "build.gradle.kts")):
        return
    tool, stack = "pmd", "java"
    binary = which(tool) or which("pmd7")
    if not binary:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install pmd (PMD 7 CLI) or run inside the lab container")
        return
    report = run_dir / "tools" / "pmd-report.json"
    cmd = [binary, "check", "-d", ".", "-f", "json",
           "-R", "category/java/errorprone.xml", "--no-progress", "--no-fail-on-violation"]
    try:
        proc, secs = run(cmd, target)
        findings = -1
        try:
            findings = sum(len(f.get("violations", [])) for f in json.loads(proc.stdout or "{}").get("files", []))
        except json.JSONDecodeError:
            pass
        report.write_text(proc.stdout or "{}")
        status_line(out, tool, stack, "ran" if proc.returncode == 0 else "failed",
                    findings, secs, cmd, (proc.stderr or "")[-300:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def prepass_c(target, run_dir, out):
    if not any((target / m).exists() for m in ("CMakeLists.txt", "Makefile", "configure.ac", "configure")):
        return
    tool, stack = "clang-tidy", "c/c++"
    binary = which(tool)
    compile_db = None
    for cand in (target / "compile_commands.json", target / "build" / "compile_commands.json"):
        if cand.exists():
            compile_db = cand
            break
    if not compile_db:
        status_line(out, tool, stack, "skipped", 0, 0, "",
                    "needs compile_commands.json (configure with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON); "
                    "otherwise run per-file inside the build container during triage")
        return
    if not binary:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "compile_commands.json found; install clang-tidy or run inside the build container")
        return
    report = run_dir / "tools" / "clang-tidy-report.txt"
    cmd_base = [binary, "-p", str(compile_db.parent)]
    entries = json.loads(compile_db.read_text())
    files = [e.get("file") for e in entries if e.get("file")][:200]
    findings, secs_start = 0, time.time()
    chunks = []
    for f in files:
        try:
            proc = subprocess.run(cmd_base + [f], cwd=target, capture_output=True,
                                  text=True, timeout=60)
            chunks.append(proc.stdout or "")
            findings += (proc.stdout or "").count("[warning:")
        except Exception:
            continue
    secs = round(time.time() - secs_start, 1)
    report.write_text("\n".join(chunks))
    status_line(out, tool, stack, "ran" if files else "failed", findings, secs,
                cmd_base + ["<up to 200 files from compile_commands.json>"],
                f"{len(files)} translation units")


PREPASS = [prepass_python, prepass_js, prepass_php, prepass_java, prepass_c]


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    target, run_dir = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    if not target.is_dir():
        print(f"target path not found: {target}")
        sys.exit(1)
    tools_dir = run_dir / "tools"
    tools_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for prepass in PREPASS:
        try:
            prepass(target, run_dir, out)
        except Exception as exc:  # a broken pre-pass must never break intake
            out.append(json.dumps({"tool": prepass.__name__, "status": "failed",
                                   "findings": -1, "seconds": 0, "cmd": "", "notes": repr(exc)[:300]},
                                  ensure_ascii=False))
    status_file = tools_dir / "status.jsonl"
    with status_file.open("a") as fh:
        for line in out:
            fh.write(line + "\n")
    for line in out:
        print(line)


if __name__ == "__main__":
    main()
