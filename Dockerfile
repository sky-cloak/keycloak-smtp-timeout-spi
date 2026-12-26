# Minimal OCI image that carries just the built JAR.
# Consumed by Keycloak image builds via:
#   COPY --from=ghcr.io/sky-cloak/keycloak-smtp-timeout-spi:vX.Y.Z /jars/*.jar /opt/keycloak/providers/
#
# There is no JRE and no entrypoint. The image is never run, only pulled from
# for its artifact layer.
FROM scratch
COPY target/keycloak-smtp-timeout-spi*.jar /jars/
USER 65534:65534
