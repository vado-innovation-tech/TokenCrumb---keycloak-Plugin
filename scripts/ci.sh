#!/usr/bin/env bash
# Local CI, run on the maintainer's machine (there is no CI on GitHub).
# Same checks the former GitHub workflow ran: build, unit tests, Testcontainers integration
# tests (`./mvnw verify`), plus the Keycloak image build.
#
#   scripts/ci.sh                 # everything
#   CI_SKIP_ITS=1 scripts/ci.sh   # unit tests only (no Docker)
#   CI_SKIP_IMAGE=1 scripts/ci.sh # without the Keycloak image
# Needs: JDK 17, Docker (colima). With colima, Testcontainers needs the socket set below.
set -euo pipefail
cd "$(dirname "$0")/.."
step() { printf '\n\033[1m▶ %s\033[0m\n' "$*"; }

if [ -z "${DOCKER_HOST:-}" ] && [ -S "$HOME/.colima/default/docker.sock" ]; then
  export DOCKER_HOST="unix://$HOME/.colima/default/docker.sock"
  export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock
fi

if [ -n "${CI_SKIP_ITS:-}" ]; then
  step "Build and unit tests"
  ./mvnw -B -ntp -DskipITs verify
else
  step "Build, unit and integration tests"
  ./mvnw -B -ntp verify
fi

if [ -z "${CI_SKIP_IMAGE:-}" ]; then
  keycloak=$(./mvnw -B -q -ntp help:evaluate -Dexpression=keycloak.version -DforceStdout)
  step "Keycloak image (Keycloak $keycloak, linux/amd64)"
  docker buildx build --platform linux/amd64 --load --build-arg "KEYCLOAK_VERSION=$keycloak" \
    -f deploy/keycloak/Dockerfile -t tokencrumb-keycloak:ci target
  docker run --rm --platform linux/amd64 --entrypoint ls tokencrumb-keycloak:ci \
    /opt/keycloak/providers/tokencrumb-keycloak-plugin.jar
fi
printf '\n\033[32m✔ CI passed\033[0m\n'
