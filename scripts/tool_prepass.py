#!/usr/bin/env python3
"""Tool lane: deterministic scanners/linters run by the ORCHESTRATOR, agent-free.

This is pipeline step 1 (between intake and scout) — see ARCHITECTURE.md §2.4.
No subagent decides whether tools run: the orchestrator executes this script
directly, so tool coverage never depends on agent behavior.

Usage: python3 scripts/tool_prepass.py <target-path> <run-dir>

Output:
  RUN_DIR/tools/<tool>-report.<fmt>   raw tool report, untouched
  RUN_DIR/tools/status.jsonl          one line per tool attempt:
      {"tool","stack","status":"ran|failed|not-installed|skipped",
       "findings":N,"seconds":T,"cmd":"...","notes":"..."}

Status semantics: "ran" = the tool executed and produced a parseable report
(clean OR with findings — many linters exit non-zero when findings exist);
"failed" = executed but no usable report (timeout, crash, unparseable output);
"not-installed" / "skipped" = the stack marker exists but the tool or its
prerequisite (e.g. compile_commands.json) is absent.

Roles after consolidation (scripts/consolidate_tools.py): candidate-generators are
semgrep (p/security-audit), ruff S-rules, cppcheck errors, golangci-lint
gosec, clang-tidy security/cert checks; phpstan/eslint/pmd/non-S ruff are
falsification aids for analyst/triage, not candidate sources.

Rules (kb/stack-profiles.md "Tool lane", ARCHITECTURE.md §2.4):
- tool output is a candidate signal and a falsification aid, NEVER a verdict;
- a partial/failed/not-installed run means UNKNOWN coverage, not a clean file;
- the lane never blocks the pipeline: this script always exits 0.
Fuzzers (AFL++/libFuzzer) are deliberately NOT in this lane: they need a
per-target instrumented build and a harness — that is triage/exploitdev
territory with the sandbox stand.
Untrusted-checkout caution (contract §8): eslint executes the target's
eslint.config.js and phpstan loads the target's .neon extensions — both run
project-controlled code on the host. For untrusted checkouts prefer running
the lane inside the sandbox container; ruff, pmd (built-in ruleset) and
cppcheck have data-only configs and are host-safe. semgrep needs network
once to fetch the ruleset (provisioning, not analysis).
Tools missing on the host may be installed into the lab container instead —
the status line records it either way.
"""

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

TIMEOUT = 300
SAST_IMAGE = "cvehunt-static:latest"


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


def sast_invocation(tool, target, args):
    """Locate a SAST tool: host binary first, else the SAST image (network none).

    Container path mounts the target at /src and exposes only stdout; untrusted
    tool configs (eslint.config.js, *.neon extensions) then execute inside the
    sandbox instead of on the host (contract §8). Returns (argv, in_container);
    argv is None when neither the host binary nor docker is available.
    """
    binary = which(tool)
    if binary:
        return [binary] + args, False
    if not which("docker"):
        return None, False
    inner = " ".join(shlex.quote(a) for a in [tool] + args)
    argv = ["docker", "run", "--rm", "--network", "none",
            "-v", f"{target.resolve()}:/src", "-w", "/src",
            SAST_IMAGE, "sh", "-c", inner]
    return argv, True


def status_line(out, tool, stack, status, findings, seconds, cmd, notes=""):
    out.append(json.dumps({
        "tool": tool, "stack": stack, "status": status, "findings": findings,
        "seconds": seconds, "cmd": " ".join(cmd), "notes": notes,
    }, ensure_ascii=False))


def prepass_python(target, run_dir, out):
    if not any((target / m).exists() for m in ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")):
        return
    tool, stack = "ruff", "python"
    argv, in_container = sast_invocation(tool, target,
                                         ["check", ".", "--output-format", "json", "--no-cache"])
    if argv is None:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install ruff (host) or docker + the cvehunt-static image")
        return
    report = run_dir / "tools" / "ruff-report.json"
    cmd = argv
    try:
        proc, secs = run(cmd, target)
        report.write_text(proc.stdout or "[]")
        parsed = True
        try:
            findings = len(json.loads(proc.stdout or "[]"))
        except json.JSONDecodeError:
            parsed, findings = False, -1
        status_line(out, tool, stack, "ran" if parsed else "failed",
                    findings, secs, cmd,
                    f"rc={proc.returncode} (1 = findings present); " + (proc.stderr or "")[-200:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def prepass_go(target, run_dir, out):
    if not (target / "go.mod").exists():
        return
    tool, stack = "golangci-lint", "go"
    binary = which(tool)
    if not binary:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install golangci-lint or run inside the lab container")
        return
    report = run_dir / "tools" / "golangci-lint-report.json"
    proc = secs = None
    parsed = False
    findings = -1
    cmd = []
    for flag in ("--out-format", "--output-format"):  # v1 / v2 CLI naming
        cmd = [binary, "run", flag, "json", "./..."]
        try:
            proc, secs = run(cmd, target)
        except subprocess.TimeoutExpired:
            status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")
            return
        try:
            findings = len(json.loads(proc.stdout or "{}").get("Issues", []))
            parsed = True
            break
        except json.JSONDecodeError:
            continue
    if not parsed:
        rc = proc.returncode if proc else "?"
        status_line(out, tool, stack, "failed", -1, secs or 0, cmd,
                    f"no parseable JSON report (rc={rc}); " + ((proc.stderr or "") if proc else "")[-200:])
        return
    report.write_text(proc.stdout or "{}")
    status_line(out, tool, stack, "ran", findings, secs, cmd,
                f"rc={proc.returncode} (non-zero = findings present); " + (proc.stderr or "")[-200:])


def prepass_js(target, run_dir, out):
    if not (target / "package.json").exists():
        return
    tool, stack = "eslint", "javascript"
    argv, in_container = sast_invocation(tool, target, [".", "--format", "json"])
    if argv is None:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install eslint (host / project devDependencies) or docker + the cvehunt-static image")
        return
    report = run_dir / "tools" / "eslint-report.json"
    cmd = argv
    try:
        proc, secs = run(cmd, target)
        findings = -1
        try:
            findings = sum(len(f.get("messages", [])) for f in json.loads(proc.stdout or "[]"))
        except json.JSONDecodeError:
            pass
        report.write_text(proc.stdout or "[]")
        parsed = True
        try:
            findings = sum(len(f.get("messages", [])) for f in json.loads(proc.stdout or "[]"))
        except json.JSONDecodeError:
            parsed, findings = False, -1
        status_line(out, tool, stack, "ran" if parsed else "failed",
                    findings, secs, cmd,
                    f"rc={proc.returncode} (1 = errors found); "
                    + (("executed inside the cvehunt-static sandbox (network none); "
                        if in_container else
                        "caution: executes the target's eslint config on the host — "
                        "for untrusted checkouts run inside the sandbox (contract §8); ")
                       + (proc.stderr or ""))[-500:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def prepass_php(target, run_dir, out):
    if not (target / "composer.json").exists():
        return
    tool, stack = "phpstan", "php"
    args = ["analyse", "--no-progress", "--output-format=json", "--memory-limit=1G"]
    if not any((target / f).exists() for f in ("phpstan.neon", "phpstan.neon.dist")):
        args += ["--level=2"]
    args += ["."]
    argv, in_container = sast_invocation(tool, target, args)
    if argv is None:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install phpstan (host, vendor/bin/phpstan via composer) or docker + the cvehunt-static image")
        return
    report = run_dir / "tools" / "phpstan-report.json"
    cmd = argv
    try:
        proc, secs = run(cmd, target)
        report.write_text(proc.stdout or "{}")
        parsed = True
        try:
            findings = json.loads(proc.stdout or "{}").get("totals", {}).get("file_errors", -1)
        except json.JSONDecodeError:
            parsed, findings = False, -1
        status_line(out, tool, stack, "ran" if parsed else "failed",
                    findings, secs, cmd,
                    f"rc={proc.returncode} (1 = errors found); "
                    + (("executed inside the cvehunt-static sandbox (network none); "
                        if in_container else
                        "caution: loads the target's phpstan/.neon extensions on the host — "
                        "for untrusted checkouts run inside the sandbox (contract §8); ")
                       + (proc.stderr or ""))[-500:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def prepass_java(target, run_dir, out):
    if not any((target / m).exists() for m in ("pom.xml", "build.gradle", "build.gradle.kts")):
        return
    tool, stack = "pmd", "java"
    args = ["check", "-d", ".", "-f", "json",
            "-R", "category/java/errorprone.xml", "--no-progress", "--no-fail-on-violation"]
    binary = which(tool) or which("pmd7")
    if binary:
        argv, in_container = [binary] + args, False
    else:
        argv, in_container = sast_invocation(tool, target, args)
    if argv is None:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install pmd (PMD 7 CLI, host) or docker + the cvehunt-static image")
        return
    report = run_dir / "tools" / "pmd-report.json"
    cmd = argv
    try:
        proc, secs = run(cmd, target)
        report.write_text(proc.stdout or "{}")
        parsed = True
        try:
            findings = sum(len(f.get("violations", [])) for f in json.loads(proc.stdout or "{}").get("files", []))
        except json.JSONDecodeError:
            parsed, findings = False, -1
        status_line(out, tool, stack, "ran" if parsed else "failed",
                    findings, secs, cmd,
                    f"rc={proc.returncode}; " + (proc.stderr or "")[-200:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def _has_c_sources(target):
    """True if the tree actually contains C/C++ sources (Makefile alone is not a marker)."""
    c_exts = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
    seen = 0
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "vendor")]
        if any(os.path.splitext(f)[1].lower() in c_exts for f in files):
            return True
        seen += len(files)
        if seen > 50000:
            break
    return False


def prepass_c(target, run_dir, out):
    if not any((target / m).exists() for m in ("CMakeLists.txt", "Makefile", "configure.ac", "configure")):
        return
    if not _has_c_sources(target):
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


def prepass_semgrep(target, run_dir, out):
    # repo-wide security scanner: runs whenever ANY supported stack is present
    markers = ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "package.json",
               "composer.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts")
    if not any((target / m).exists() for m in markers) and not _has_c_sources(target):
        return
    tool, stack = "semgrep", "multi-stack"
    binary = which(tool)
    if not binary:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install semgrep (pip install semgrep / brew install semgrep); "
                    "p/security-audit ruleset is fetched on first run (network once, provisioning)")
        return
    report = run_dir / "tools" / "semgrep-report.json"
    cmd = [binary, "scan", "--json", "--quiet", "--config", "p/security-audit", "."]
    try:
        proc, secs = run(cmd, target)
        parsed = True
        try:
            findings = len(json.loads(proc.stdout or "{}").get("results", []))
        except json.JSONDecodeError:
            parsed, findings = False, -1
        status_line(out, tool, stack, "ran" if parsed else "failed",
                    findings, secs, cmd,
                    f"rc={proc.returncode}; " + (proc.stderr or "")[-300:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


def prepass_cppcheck(target, run_dir, out):
    if not _has_c_sources(target):
        return
    tool, stack = "cppcheck", "c/c++"
    binary = which(tool)
    if not binary:
        status_line(out, tool, stack, "not-installed", 0, 0, "",
                    "install cppcheck (brew install cppcheck) or run inside the build container")
        return
    report = run_dir / "tools" / "cppcheck-report.xml"
    cmd = [binary, "-q", "--xml", "--enable=warning", "."]
    try:
        proc, secs = run(cmd, target)
        report_text = proc.stderr or ""  # cppcheck --xml writes the report to stderr
        report.write_text(report_text)
        findings = report_text.count("<error ")
        status_line(out, tool, stack, "ran" if "<results" in report_text else "failed",
                    findings, secs, cmd,
                    f"rc={proc.returncode}; " + (proc.stdout or "")[-200:])
    except subprocess.TimeoutExpired:
        status_line(out, tool, stack, "failed", -1, TIMEOUT, cmd, "timeout")


PREPASS = [prepass_python, prepass_go, prepass_js, prepass_php, prepass_java,
           prepass_semgrep, prepass_c, prepass_cppcheck]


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
