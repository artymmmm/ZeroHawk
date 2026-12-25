#!/usr/bin/env bash
# Run the stage-1 tool lane inside cvehunt-static (same artifacts as a
# host run). The lane stays orchestrator-owned and agent-free; this only
# moves its runtime into the container. semgrep registry configs need
# the network — pass --network-for-semgrep for those runs.
#
# Usage: bash lab/run_lane.sh <target_path> <run_dir> [--network-for-semgrep]
set -euo pipefail

TARGET=$(cd "$1" && pwd)
RUN=$(cd "$2" && pwd)
NET="--network=none"
[ "${3:-}" = "--network-for-semgrep" ] && NET=""

exec docker run --rm $NET \
    -v "$TARGET:/target:ro" \
    -v "$RUN:/run" \
    cvehunt-static lane /target /run
