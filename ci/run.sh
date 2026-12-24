#!/usr/bin/env bash
# Only for the disposable GitHub-hosted project selected by the workflow.
set -euo pipefail
umask 077
[[ "$GITHUB_RUN_ID" =~ ^[0-9]{1,22}$ ]]
[[ "$GITHUB_RUN_NUMBER" == 1 && "$GITHUB_RUN_ATTEMPT" == 1 && "$GITHUB_EVENT_NAME" == workflow_dispatch ]]
[[ "$RUNNER_OS" == Linux && "$RUNNER_ARCH" == X64 && "$RUNNER_ENVIRONMENT" == github-hosted ]]
[[ "$COMPOSE_PROJECT_NAME" == "silt-cold-$GITHUB_RUN_ID" ]]
[[ "$RUNNER_TEMP" == /* && -d "$RUNNER_TEMP" && ! -L "$RUNNER_TEMP" ]]
work="$RUNNER_TEMP/$COMPOSE_PROJECT_NAME"
[[ -d "$work" && ! -L "$work" && -f "$work/compose.yaml" && ! -L "$work/compose.yaml" ]]
[[ "$0" == "$work/ci/run.sh" && -f "$work/SHA256SUMS" && ! -L "$work/SHA256SUMS" ]]
cd "$work"
unset COMPOSE_FILE COMPOSE_PROFILES COMPOSE_ENV_FILES DOCKER_CONTEXT DOCKER_HOST
export COMPOSE_DISABLE_ENV_FILE=1
label="label=com.docker.compose.project=$COMPOSE_PROJECT_NAME"
summary() {
  printf '%s\n' "$1"
  printf '%s\n' "- $1" >> "$GITHUB_STEP_SUMMARY"
}
step() {
  local title="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    summary "PASS | $title"
  else
    summary "FAIL | $title"
    return 1
  fi
}
empty_stack() {
  local v c n
  v=$(docker volume ls -q --filter "$label") || return 1
  c=$(docker ps -aq --filter "$label") || return 1
  n=$(docker network ls -q --filter "$label") || return 1
  [[ -z "$v$c$n" ]]
}
case "${1:-}" in
  preflight)
    step "Staged manifest" sha256sum --check --quiet SHA256SUMS
    step "Docker Compose available" docker compose version
    step "No project resources exist" empty_stack
    step "Compose configuration" docker compose config --quiet
    ;;
  exercise)
    step "Fresh build and healthy services" docker compose up --build -d --wait
    step "Service inventory" docker compose ps
    step "Published loopback health" curl -fsS http://127.0.0.1:8134/api/v1/health
    step "Isolated API and SQLite regression" docker compose exec -T api python -B verify.py
    step "Two key versions, private mounts, restricted DB and cache" docker compose exec -T api python -B -m tests.probe seed --isolated-compose
    step "Remove services, retain named volumes" docker compose down
    step "Recreate on retained volumes" docker compose up -d --wait
    step "Restored loopback health" curl -fsS http://127.0.0.1:8134/api/v1/health
    step "Retained audit head, scoped approval, one-use reads and withdrawal" docker compose exec -T api python -B -m tests.probe recover --isolated-compose
    step "Restart API" docker compose restart api
    step "Wait until API is healthy" docker compose up -d --wait --no-deps api
    step "Post-restart loopback health" curl -fsS http://127.0.0.1:8134/api/v1/health
    step "Deleted rows stay absent, stale tokens denied, chain intact" docker compose exec -T api python -B -m tests.probe withdrawn --isolated-compose
    ;;
  cleanup)
    step "Remove isolated stack and test volumes" docker compose down --volumes --remove-orphans
    step "No remaining project containers, volumes or networks" empty_stack
    ;;
  *) exit 2 ;;
esac
