# keycloak-smtp-timeout-spi

Keycloak provider that caps SMTP connect, read and write time for every realm.

Keycloak sends realm mail while the request's database transaction is open. A mail server that accepts a connection and never answers keeps a pooled database connection "idle in transaction" for as long as the send waits, and enough of them exhaust the pool. This provider replaces Keycloak's email sender and bounds every wait.

## Behaviour

- Connect, read and write timeouts are each at most 5 seconds.
- A realm with no timeout set, or one longer than 5 seconds, sends with 5 seconds.
- A realm that sets a shorter value keeps it. Set it in the realm's SMTP attributes, in milliseconds: `connectionTimeout`, `timeout` (read) and `writeTimeout`. Zero, negative and unparseable values are treated as unset.
- Host, port, TLS, STARTTLS, auth, from, reply-to and envelope sender are used exactly as Keycloak's own sender uses them.
- Keycloak 26.5.0 and later use the stock sender with capped settings. On earlier versions the provider sends the mail itself, using Keycloak's authenticators from 26.2.0 onward.
- The cap applies to SMTP set in the admin console or by any other means. Stored realm settings are not changed.
- Every mail path (event listener, verify email, reset password) goes through the provider.

The provider id is `skycloak-smtp-timeout`. It has a higher order than Keycloak's `default` sender, so no `--spi-email-sender-provider` setting is needed.

## Install

Copy `keycloak-smtp-timeout-spi.jar` into `/opt/keycloak/providers/` and rebuild or restart Keycloak. One JAR works on Keycloak 25.x and 26.x.

The published provider image holds the JAR under `/jars/` and can be used from an image build:

```
COPY --from=ghcr.io/sky-cloak/keycloak-smtp-timeout-spi:vX.Y.Z /jars/*.jar /opt/keycloak/providers/
```

## Build and test

```
mvn test                                  # unit tests
mvn -DskipITs package                     # target/keycloak-smtp-timeout-spi.jar
mvn verify                                # also runs SmtpTimeoutIT, which needs Docker
mvn -Dkeycloak.image.version=25.0.6 verify # test the default build against Keycloak 25.0.6
```

`SmtpTimeoutIT` starts Keycloak, Postgres and a mail server with Testcontainers, reaches test-host listeners through the Docker host gateway, and covers:

- mail to a healthy server arriving with the realm's from address, reply-to, envelope sender and recipient;
- a black-holed SMTP host (accepts TCP, never answers) with the email event listener on and a failed login: the request returns within the cap plus a margin and no connection stays idle in transaction longer than that;
- a realm timeout shorter than the cap being kept, and a longer one lowered;
- an SMTP connection timing out near the cap when the destination listener has a full backlog and leaves new connections unanswered;
- the same black-holed case without the provider, where the connection is held well past 5 seconds.

## Release

Bump `version` in `pom.xml`, merge, then push the tag `vX.Y.Z` matching it. The release workflow pushes the provider image to GHCR before attaching the JAR to a GitHub release.
