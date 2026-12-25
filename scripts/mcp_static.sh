#!/usr/bin/env bash
# MCP launcher for the static-tools server (referenced by the
# machine-local .opencode/opencode.jsonc). Graceful by design:
#   docker daemon up   -> full server inside cvehunt-static (9 scan tools)
#   daemon down        -> idle stub (zero tools): the connection stays
#                         clean - no error noise, no manual toggling.
# Mounts resolve relative to this script, so the wiring is portable
# across machines; the stage-1 lane is unaffected (lab/run_lane.sh).
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if docker info >/dev/null 2>&1 && docker image inspect cvehunt-static >/dev/null 2>&1; then
    exec docker run --rm -i \
        -v "$ROOT:/ws:ro" \
        -v "$ROOT/runs:/ws/runs" \
        cvehunt-static mcp
fi

exec python3 "$ROOT/scripts/mcp_idle_stub.py"
