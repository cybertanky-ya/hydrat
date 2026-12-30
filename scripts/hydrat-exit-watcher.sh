#!/usr/bin/env bash
# Hydrat exit watcher: react to Docker container start events by running the
# host exit router oneshot. Configured as a long-running systemd service.
set -Eeuo pipefail

CONTAINER_NAME="${HYDRAT_CONTAINER:-}"
RESOLVED_CONTAINER=""

log() {
  printf '%s hydrat-exit-watcher: %s\n' "$(date -Is)" "$*" >&2
}

resolve_container() {
  if [[ -n "$CONTAINER_NAME" ]]; then
    RESOLVED_CONTAINER="$CONTAINER_NAME"
    return 0
  fi
  if docker inspect hydrat >/dev/null 2>&1; then
    RESOLVED_CONTAINER="hydrat"
    return 0
  fi
  RESOLVED_CONTAINER=$(docker ps \
    --filter 'label=com.docker.compose.service=gateway' \
    --format '{{.Names}}' 2>/dev/null | head -n1 || true)
  [[ -n "$RESOLVED_CONTAINER" ]] || return 1
  return 0
}

trigger_router() {
  if ! systemctl start hydrat-exit-router.service; then
    log "failed to start hydrat-exit-router.service"
  fi
}

command -v docker >/dev/null 2>&1 || {
  log "docker is not installed"
  exit 1
}
command -v systemctl >/dev/null 2>&1 || {
  log "systemctl is not installed"
  exit 1
}

# Reconcile once when the watcher starts (unless systemd itself triggers it).
if resolve_container; then
  if [[ "$(docker inspect -f '{{.State.Running}}' "$RESOLVED_CONTAINER" 2>/dev/null || true)" == "true" ]]; then
    trigger_router
  fi
  log "listening for start events of container ${RESOLVED_CONTAINER}"
  docker events \
    --filter "container=${RESOLVED_CONTAINER}" \
    --filter 'event=start' \
    --format '{{.Action}}' |
    while IFS= read -r action; do
      if [[ "$action" == "start" ]]; then
        trigger_router
      fi
    done
else
  log "hydrat gateway container not found yet; listening for all container start events"
  docker events \
    --filter 'event=start' \
    --format '{{.Action}}' |
    while IFS= read -r action; do
      if [[ "$action" == "start" ]]; then
        trigger_router
      fi
    done
fi
