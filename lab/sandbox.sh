#!/usr/bin/env bash
# Sandbox contract for hunt runs. Backend: CVE_SANDBOX=docker (default) | vm | manual.
# Usage:
#   sandbox.sh up <run> <image>          — bring up a target instance
#   sandbox.sh exec <run> -- <cmd...>    — run a command inside
#   sandbox.sh push <run> <local> <remote> — copy a file into the instance
#   sandbox.sh commit <run> <tag>        — snapshot the instance as an image
#                                          (two-phase provisioning: provision
#                                          with CVE_SANDBOX_NET=bridge, commit,
#                                          then up the snapshot with net=none)
#   sandbox.sh console <run>             — tail of logs/console
#   sandbox.sh reset <run>               — reset to a clean state
set -euo pipefail

SANDBOX="${CVE_SANDBOX:-docker}"
NET="${CVE_SANDBOX_NET:-none}"

# The docker daemon must be running. On macOS the docker CLI does not start
# the daemon itself: a running Docker Desktop is required. Check before any
# operation so the agent gets a clear error instead of a cascade of failures mid-stage.
if ! docker info >/dev/null 2>&1; then
  echo "docker daemon unavailable." >&2
  if [ "$(uname -s)" = "Darwin" ]; then
    echo "On macOS, first start Docker Desktop: open -a Docker — then wait for readiness (check: docker info)." >&2
    if [ "${CVE_SANDBOX_AUTOSTART:-0}" = "1" ]; then
      open -a Docker 2>/dev/null || true
      echo "waiting for the daemon (up to 120 s)..." >&2
      i=0
      while [ "$i" -lt 60 ] && ! docker info >/dev/null 2>&1; do sleep 2; i=$((i+1)); done
    fi
  fi
  docker info >/dev/null 2>&1 || { echo "the daemon never came up — stage requires a human." >&2; exit 1; }
fi

[ $# -ge 2 ] || { echo "usage: sandbox.sh <up|exec|push|commit|console|reset> <run> [args...]" >&2; exit 2; }
OP="$1"; RUN="$2"; shift 2

case "$SANDBOX" in
docker)
  NAME="cvehunt-${RUN}"
  case "$OP" in
    up)
      IMAGE="${1:?target image required: sandbox.sh up <run> <image>}"; shift || true
      docker rm -f "$NAME" >/dev/null 2>&1 || true
      NETFLAG="--network none"; [ "$NET" != "none" ] && NETFLAG="--network $NET"
      # Memory guard (2026-12-29 incident): 12+ unconstrained GeoServer containers
      # overcommitted the host and wedged all of userspace. Every sandbox instance
      # is capped at creation; raise per stand via the env (heavyweight targets:
      # CVE_SANDBOX_MEM=2g, one stand at a time). The docker.service slice carries
      # a hard total cap (MemoryMax) as the second layer.
      MEM="${CVE_SANDBOX_MEM:-1g}"; MEMSWAP="${CVE_SANDBOX_MEMSWAP:-2g}"; CPUS="${CVE_SANDBOX_CPUS:-2}"
      # shellcheck disable=SC2086
      docker run -d --name "$NAME" $NETFLAG --memory "$MEM" --memory-swap "$MEMSWAP" --cpus "$CPUS" --read-only=false "$IMAGE" sleep infinity >/dev/null
      echo "up: $NAME ($IMAGE, net=$NET, mem=$MEM, cpus=$CPUS)" ;;
    exec)
      USER="${CVE_SANDBOX_USER:-nobody}"
      UFLAG=""; [ "$USER" != "root" ] && UFLAG="-u $USER"
      # The optional "--" separator from usage is consumed here: docker exec does
      # not strip it itself (2026-12-15 incident: exit 127 "exec: --" on some calls),
      # so BOTH forms are accepted: "exec <run> -- <cmd>" and "exec <run> <cmd>".
      [ "${1:-}" = "--" ] && shift || true
      # shellcheck disable=SC2086
      docker exec $UFLAG "$NAME" "$@" ;;
    push)
      [ $# -ge 2 ] || { echo "usage: sandbox.sh push <run> <local> <remote>" >&2; exit 2; }
      docker cp "$1" "$NAME:$2" ;;
    console)
      docker logs --tail 200 "$NAME" 2>&1 ;;
    commit)
      [ $# -ge 1 ] || { echo "usage: sandbox.sh commit <run> <tag>" >&2; exit 2; }
      docker commit "$NAME" "$1" >/dev/null
      echo "commit: $NAME -> $1" ;;
    reset)
      IMAGE="$(docker inspect -f '{{.Config.Image}}' "$NAME" 2>/dev/null || true)"
      [ -n "$IMAGE" ] || { echo "reset: instance $NAME not found" >&2; exit 1; }
      "$0" up "$RUN" "$IMAGE" ;;
    *) echo "unknown operation: $OP" >&2; exit 2 ;;
  esac ;;
vm|manual)
  echo "Backend $SANDBOX is not implemented yet — see lab/README.md. For manual, up/reset are performed by a human." >&2
  exit 2 ;;
*) echo "unknown backend: $SANDBOX" >&2; exit 2 ;;
esac
