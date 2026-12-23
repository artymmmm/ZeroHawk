#!/usr/bin/env bash
# Контракт песочницы для прогонов охоты. Бэкенд: CVE_SANDBOX=docker (по умолчанию) | vm | manual.
# Использование:
#   sandbox.sh up <run> <image>          — поднять экземпляр цели
#   sandbox.sh exec <run> -- <cmd...>    — выполнить команду внутри
#   sandbox.sh console <run>             — хвост логов/консоли
#   sandbox.sh reset <run>               — сброс к чистому состоянию
set -euo pipefail

SANDBOX="${CVE_SANDBOX:-docker}"
NET="${CVE_SANDBOX_NET:-none}"

# Демон docker должен работать. На macOS docker CLI не поднимает демона сам:
# нужен запущенный Docker Desktop. Проверка до любой операции, чтобы агент
# получал понятную ошибку вместо каскада сбоёв посреди стадии.
if ! docker info >/dev/null 2>&1; then
  echo "Демон docker недоступен." >&2
  if [ "$(uname -s)" = "Darwin" ]; then
    echo "На macOS сначала запусти Docker Desktop: open -a Docker — и дождись готовности (проверка: docker info)." >&2
    if [ "${CVE_SANDBOX_AUTOSTART:-0}" = "1" ]; then
      open -a Docker 2>/dev/null || true
      echo "Ожидаю демон (до 120 с)..." >&2
      i=0
      while [ "$i" -lt 60 ] && ! docker info >/dev/null 2>&1; do sleep 2; i=$((i+1)); done
    fi
  fi
  docker info >/dev/null 2>&1 || { echo "Демон так и не поднялся — stage требует человека." >&2; exit 1; }
fi

[ $# -ge 2 ] || { echo "usage: sandbox.sh <up|exec|push|console|reset> <run> [args...]" >&2; exit 2; }
OP="$1"; RUN="$2"; shift 2

case "$SANDBOX" in
docker)
  NAME="cvehunt-${RUN}"
  case "$OP" in
    up)
      IMAGE="${1:?нужен образ цели: sandbox.sh up <run> <image>}"; shift || true
      docker rm -f "$NAME" >/dev/null 2>&1 || true
      NETFLAG="--network none"; [ "$NET" != "none" ] && NETFLAG="--network $NET"
      # shellcheck disable=SC2086
      docker run -d --name "$NAME" $NETFLAG --read-only=false "$IMAGE" sleep infinity >/dev/null
      echo "up: $NAME ($IMAGE, net=$NET)" ;;
    exec)
      USER="${CVE_SANDBOX_USER:-nobody}"
      UFLAG=""; [ "$USER" != "root" ] && UFLAG="-u $USER"
      # Опциональный разделитель "--" из usage съедаем здесь: docker exec сам его
      # не стрипает (инцидент 2026-12-15: exit 127 "exec: --" на части вызовов),
      # поэтому принимаем ОБЕ формы: "exec <run> -- <cmd>" и "exec <run> <cmd>".
      [ "${1:-}" = "--" ] && shift || true
      # shellcheck disable=SC2086
      docker exec $UFLAG "$NAME" "$@" ;;
    push)
      [ $# -ge 2 ] || { echo "usage: sandbox.sh push <run> <local> <remote>" >&2; exit 2; }
      docker cp "$1" "$NAME:$2" ;;
    console)
      docker logs --tail 200 "$NAME" 2>&1 ;;
    reset)
      IMAGE="$(docker inspect -f '{{.Config.Image}}' "$NAME" 2>/dev/null || true)"
      [ -n "$IMAGE" ] || { echo "reset: экземпляр $NAME не найден" >&2; exit 1; }
      "$0" up "$RUN" "$IMAGE" ;;
    *) echo "неизвестная операция: $OP" >&2; exit 2 ;;
  esac ;;
vm|manual)
  echo "Бэкенд $SANDBOX пока не реализован — см. lab/README.md. Для manual операции up/reset выполняет человек." >&2
  exit 2 ;;
*) echo "неизвестный бэкенд: $SANDBOX" >&2; exit 2 ;;
esac
