# Keycloak with the TokenCrumb provider, built ahead of time (`kc.sh build`).
#
# The release workflow passes the JAR it has just built and tested as the build context file
# `tokencrumb-keycloak-plugin.jar`. Locally:
#   ./mvnw -DskipITs package
#   docker build -f deploy/keycloak/Dockerfile -t tokencrumb-keycloak target
# Build-time options (database vendor, health endpoints) are fixed by `kc.sh build`; run the
# image with `start --optimized` and the runtime options (hostname, database URL, credentials).
ARG KEYCLOAK_VERSION=26.4.7
FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION} AS builder
ARG KC_DB=postgres
ENV KC_DB=${KC_DB} \
    KC_HEALTH_ENABLED=true \
    KC_METRICS_ENABLED=true
COPY --chown=keycloak:keycloak tokencrumb-keycloak-plugin.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build

FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}
COPY --from=builder /opt/keycloak/ /opt/keycloak/
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
CMD ["start", "--optimized"]
