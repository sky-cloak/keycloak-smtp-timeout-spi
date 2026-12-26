package io.skycloak.keycloak.smtptimeout;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

/**
 * Runs Keycloak against Postgres with the provider JAR and sends realm mail through it.
 *
 * <p>A login with a wrong password raises a LOGIN_ERROR event, and the realm's email event
 * listener sends mail for it while the request's transaction is open. Pointing the realm's SMTP
 * at a host that accepts the connection and never answers reproduces a mail server that hangs.
 */
class SmtpTimeoutIT {

    private static final String KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:" + System.getProperty("keycloak.image.version", "26.1.4");
    private static final String PROVIDER_JAR = System.getProperty("provider.jar", "target/keycloak-smtp-timeout-spi.jar");
    private static final String REALM = "mailtest";
    private static final String CLIENT = "probe";
    private static final String USER = "alice";
    private static final String USER_EMAIL = "alice@example.org";
    private static final String FROM = "noreply@example.org";
    /** Name under which the Keycloak container reaches listeners in the test JVM. */
    private static final String HOST_ALIAS = "test-host";

    /** Cap of 5 seconds plus room for the request itself and for the polling interval. */
    private static final long CAPPED_LIMIT_MILLIS = 8_000;
    /** The cap is 5 seconds, so a request held by the black hole takes close to that, not less. */
    private static final long CAP_FLOOR_MILLIS = 4_500;
    /** Keycloak's own sender waits 10 seconds for a reply, so anything near that shows the guard is off. */
    private static final long UNGUARDED_FLOOR_MILLIS = 9_000;

    private final ObjectMapper json = new ObjectMapper();
    private final HttpClient http = HttpClient.newHttpClient();

    private Network network;
    private PostgreSQLContainer<?> postgres;
    private GenericContainer<?> keycloak;
    private BlackHole blackHole;
    private Path trustedCertificate;

    @BeforeAll
    static void recordTestcontainersSession() throws IOException {
        String sessionFile = System.getenv("TESTCONTAINERS_SESSION_FILE");
        if (sessionFile != null) {
            Files.writeString(Path.of(sessionFile), DockerClientFactory.SESSION_ID);
        }
    }

    @BeforeEach
    void startNetwork() {
        network = Network.newNetwork();
    }

    @AfterEach
    void stopAll() throws IOException {
        if (keycloak != null) {
            keycloak.stop();
        }
        if (postgres != null) {
            postgres.stop();
        }
        if (blackHole != null) {
            blackHole.close();
        }
        network.close();
    }

    @Test
    void healthyMailServerReceivesTheMailWithTheRealmsSettings() throws Exception {
        try (GenericContainer<?> mail = mailServer()
                .withEnv("MP_SMTP_AUTH_ACCEPT_ANY", "1")
                .withEnv("MP_SMTP_AUTH_ALLOW_INSECURE", "1")) {
            mail.start();
            startKeycloak(true);
            createRealm(Map.ofEntries(
                    Map.entry("host", "mail"),
                    Map.entry("port", "1025"),
                    Map.entry("from", FROM),
                    Map.entry("fromDisplayName", "Example Sender"),
                    Map.entry("replyTo", "replies@example.org"),
                    Map.entry("replyToDisplayName", "Example Replies"),
                    Map.entry("envelopeFrom", "bounces@example.org"),
                    Map.entry("auth", "true"),
                    Map.entry("user", "mailer"),
                    Map.entry("password", "mailer-pass"),
                    Map.entry("ssl", "false"),
                    Map.entry("starttls", "false")));

            long took = failedLogin();

            assertTrue(took < CAPPED_LIMIT_MILLIS, "login took " + took + " ms");
            JsonNode message = awaitMessage(mail);
            assertEquals(FROM, message.at("/From/Address").asText());
            assertEquals("Example Sender", message.at("/From/Name").asText());
            assertEquals(USER_EMAIL, message.at("/To/0/Address").asText());
            assertEquals("replies@example.org", message.at("/ReplyTo/0/Address").asText());
            assertEquals("Example Replies", message.at("/ReplyTo/0/Name").asText());
            String url = mailApi(mail) + "/message/" + message.path("ID").asText();
            assertEquals("bounces@example.org", getJson(url).path("ReturnPath").asText());
        }
    }

    @Test
    void startTlsAndAuthSettingsReachTheMailServerUnchanged(@TempDir Path certificates) throws Exception {
        Path certificate = certificates.resolve("tls.crt");
        Path key = certificates.resolve("tls.key");
        trustedCertificate = certificate;
        generateCertificate(certificates, certificate, key);
        try (GenericContainer<?> mail = mailServer()
                // The server accepts only this user and password, and only after STARTTLS, so a delivered
                // message shows the provider sent exactly these over the upgraded connection.
                .withEnv("MP_SMTP_AUTH", "mailer:mailer-pass")
                .withEnv("MP_SMTP_REQUIRE_STARTTLS", "1")
                .withEnv("MP_SMTP_TLS_CERT", "/certs/tls.crt")
                .withEnv("MP_SMTP_TLS_KEY", "/certs/tls.key")
                .withCopyFileToContainer(MountableFile.forHostPath(certificate), "/certs/tls.crt")
                .withCopyFileToContainer(MountableFile.forHostPath(key), "/certs/tls.key")) {
            mail.start();
            startKeycloak(true);
            createRealm(Map.of(
                    "host", "mail",
                    "port", "1025",
                    "from", FROM,
                    "auth", "true",
                    "user", "mailer",
                    "password", "mailer-pass",
                    "ssl", "false",
                    "starttls", "true"));

            long took = failedLogin();

            assertTrue(took < CAPPED_LIMIT_MILLIS, "login took " + took + " ms");
            JsonNode message = awaitMessage(mail);
            assertEquals(FROM, message.at("/From/Address").asText());
            assertEquals(USER_EMAIL, message.at("/To/0/Address").asText());
        }
    }

    @Test
    void implicitTlsAndAuthSettingsReachTheMailServerUnchanged(@TempDir Path certificates) throws Exception {
        Path certificate = certificates.resolve("tls.crt");
        Path key = certificates.resolve("tls.key");
        trustedCertificate = certificate;
        generateCertificate(certificates, certificate, key);
        try (GenericContainer<?> mail = mailServer()
                // The server speaks TLS from the first byte and accepts only this user and password, so a
                // delivered message shows the provider connected with implicit TLS and sent these.
                .withEnv("MP_SMTP_AUTH", "mailer:mailer-pass")
                .withEnv("MP_SMTP_REQUIRE_TLS", "1")
                .withEnv("MP_SMTP_TLS_CERT", "/certs/tls.crt")
                .withEnv("MP_SMTP_TLS_KEY", "/certs/tls.key")
                .withCopyFileToContainer(MountableFile.forHostPath(certificate), "/certs/tls.crt")
                .withCopyFileToContainer(MountableFile.forHostPath(key), "/certs/tls.key")) {
            mail.start();
            startKeycloak(true);
            createRealm(Map.of(
                    "host", "mail",
                    "port", "1025",
                    "from", FROM,
                    "auth", "true",
                    "user", "mailer",
                    "password", "mailer-pass",
                    "ssl", "true",
                    "starttls", "false"));

            long took = failedLogin();

            assertTrue(took < CAPPED_LIMIT_MILLIS, "login took " + took + " ms");
            JsonNode message = awaitMessage(mail);
            assertEquals(FROM, message.at("/From/Address").asText());
            assertEquals(USER_EMAIL, message.at("/To/0/Address").asText());
        }
    }

    @Test
    void blackHoledSmtpHostReleasesTheRequestAndTheDatabaseConnectionWithinTheCap() throws Exception {
        blackHole = new BlackHole();
        startKeycloak(true);
        createRealm(blackHoleSmtp(Map.of()));

        Probe probe = observeFailedLogin();

        assertTrue(blackHole.connections.get() > 0, "Keycloak never reached the black-holed host");
        assertTrue(probe.requestMillis < CAPPED_LIMIT_MILLIS, "login took " + probe.requestMillis + " ms");
        assertTrue(probe.longestIdleInTransactionMillis < CAPPED_LIMIT_MILLIS,
                "a connection stayed idle in transaction for " + probe.longestIdleInTransactionMillis + " ms");
    }

    @Test
    void realmTimeoutShorterThanTheCapIsKept() throws Exception {
        blackHole = new BlackHole();
        startKeycloak(true);
        createRealm(blackHoleSmtp(Map.of("connectionTimeout", "1000", "timeout", "2000", "writeTimeout", "1000")));

        Probe probe = observeFailedLogin();

        assertTrue(blackHole.connections.get() > 0, "Keycloak never reached the black-holed host");
        assertTrue(probe.requestMillis < 4_500, "login took " + probe.requestMillis + " ms");
    }

    @Test
    void realmTimeoutLongerThanTheCapIsLowered() throws Exception {
        blackHole = new BlackHole();
        startKeycloak(true);
        createRealm(blackHoleSmtp(Map.of("connectionTimeout", "60000", "timeout", "60000", "writeTimeout", "60000")));

        Probe probe = observeFailedLogin();

        assertTrue(blackHole.connections.get() > 0, "Keycloak never reached the black-holed host");
        assertTrue(probe.requestMillis >= CAP_FLOOR_MILLIS, "login took only " + probe.requestMillis + " ms");
        assertTrue(probe.requestMillis < CAPPED_LIMIT_MILLIS, "login took " + probe.requestMillis + " ms");
    }

    @Test
    void smtpConnectionTimeoutIsCappedWhenTcpDoesNotConnect() throws Exception {
        // A listener that never accepts and whose backlog is full leaves new connection attempts unanswered.
        try (FullBacklog destination = new FullBacklog()) {
            startKeycloak(true);
            createRealm(Map.of(
                    "host", HOST_ALIAS,
                    "port", Integer.toString(destination.port()),
                    "from", FROM,
                    "connectionTimeout", "60000",
                    "timeout", "60000",
                    "writeTimeout", "60000"));

            long took = failedLogin();

            assertTrue(destination.leavesNewConnectionsUnanswered(), "the destination answered a new connection");
            assertTrue(took >= CAP_FLOOR_MILLIS, "login took only " + took + " ms");
            assertTrue(took < CAPPED_LIMIT_MILLIS, "login took " + took + " ms");
        }
    }

    /** The same scenario without the provider, so the tests above cannot pass by chance. */
    @Test
    void withoutTheProviderTheBlackHoledHostHoldsTheConnectionWellPastTheCap() throws Exception {
        blackHole = new BlackHole();
        startKeycloak(false);
        createRealm(blackHoleSmtp(Map.of()));

        Probe probe = observeFailedLogin();

        assertTrue(blackHole.connections.get() > 0, "Keycloak never reached the black-holed host");
        assertTrue(probe.requestMillis >= UNGUARDED_FLOOR_MILLIS, "login took only " + probe.requestMillis + " ms");
        assertTrue(probe.longestIdleInTransactionMillis >= UNGUARDED_FLOOR_MILLIS,
                "longest idle in transaction was only " + probe.longestIdleInTransactionMillis + " ms");
    }

    // ---- environment ------------------------------------------------------------------------

    private GenericContainer<?> mailServer() {
        return new GenericContainer<>("axllent/mailpit:v1.21.8")
                .withNetwork(network)
                .withNetworkAliases("mail")
                .withExposedPorts(1025, 8025)
                .waitingFor(Wait.forHttp("/api/v1/info").forPort(8025));
    }

    private void startKeycloak(boolean withProvider) {
        postgres = new PostgreSQLContainer<>("postgres:16.6-alpine")
                .withNetwork(network)
                .withNetworkAliases("db")
                .withDatabaseName("keycloak")
                .withUsername("keycloak")
                .withPassword("keycloak");
        postgres.start();

        keycloak = new GenericContainer<>(KEYCLOAK_IMAGE)
                .withNetwork(network)
                .withEnv("KC_DB", "postgres")
                .withEnv("KC_DB_URL", "jdbc:postgresql://db:5432/keycloak")
                .withEnv("KC_DB_USERNAME", "keycloak")
                .withEnv("KC_DB_PASSWORD", "keycloak")
                .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
                .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
                .withEnv("KEYCLOAK_ADMIN", "admin")
                .withEnv("KEYCLOAK_ADMIN_PASSWORD", "admin")
                .withExtraHost(HOST_ALIAS, "host-gateway")
                .withExposedPorts(8080)
                .withCommand("start-dev")
                .waitingFor(Wait.forHttp("/realms/master").forPort(8080).withStartupTimeout(Duration.ofMinutes(4)));
        if (trustedCertificate != null) {
            // Keycloak trusts every certificate placed in its truststores directory.
            keycloak.withCopyFileToContainer(MountableFile.forHostPath(trustedCertificate),
                    "/opt/keycloak/conf/truststores/mail.crt");
        }
        if (withProvider) {
            keycloak.withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of(PROVIDER_JAR).toAbsolutePath()),
                    "/opt/keycloak/providers/keycloak-smtp-timeout-spi.jar");
        }
        keycloak.start();
    }

    /** A self-signed certificate for the host name "mail", written as PEM files. */
    private static void generateCertificate(Path directory, Path certificate, Path key) throws Exception {
        Path store = directory.resolve("tls.p12");
        Path keytool = Path.of(System.getProperty("java.home"), "bin", "keytool");
        Process process = new ProcessBuilder(keytool.toString(), "-genkeypair", "-alias", "mail", "-keyalg", "RSA",
                "-keysize", "2048", "-validity", "2", "-dname", "CN=mail", "-ext", "SAN=dns:mail",
                "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass", "changeit")
                .redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);

        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keyStore.load(in, "changeit".toCharArray());
        }
        writePem(certificate, "CERTIFICATE", keyStore.getCertificate("mail").getEncoded());
        writePem(key, "PRIVATE KEY", keyStore.getKey("mail", "changeit".toCharArray()).getEncoded());
    }

    private static void writePem(Path file, String type, byte[] der) throws IOException {
        Base64.Encoder base64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII));
        Files.writeString(file, "-----BEGIN " + type + "-----\n"
                + base64.encodeToString(der)
                + "\n-----END " + type + "-----\n");
    }

    private Map<String, String> blackHoleSmtp(Map<String, String> extra) {
        java.util.Map<String, String> smtp = new java.util.HashMap<>(Map.of(
                "host", HOST_ALIAS,
                "port", Integer.toString(blackHole.port()),
                "from", FROM,
                "auth", "false",
                "ssl", "false",
                "starttls", "false"));
        smtp.putAll(extra);
        return smtp;
    }

    // ---- Keycloak admin and login -----------------------------------------------------------

    private String base() {
        return "http://" + keycloak.getHost() + ":" + keycloak.getMappedPort(8080);
    }

    private String adminToken() throws Exception {
        String form = "grant_type=password&client_id=admin-cli&username=admin&password=admin";
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create(base() + "/realms/master/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        return json.readTree(response.body()).get("access_token").asText();
    }

    private void createRealm(Map<String, String> smtp) throws Exception {
        Map<String, Object> realm = Map.of(
                "realm", REALM,
                "enabled", true,
                "eventsEnabled", true,
                "eventsListeners", List.of("jboss-logging", "email"),
                "smtpServer", smtp,
                "clients", List.of(Map.of(
                        "clientId", CLIENT,
                        "publicClient", true,
                        "directAccessGrantsEnabled", true)),
                "users", List.of(Map.of(
                        "username", USER,
                        "email", USER_EMAIL,
                        "firstName", "Alice",
                        "lastName", "Example",
                        "enabled", true,
                        "emailVerified", true,
                        "credentials", List.of(Map.of("type", "password", "value", "correct-password", "temporary", false)))));
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create(base() + "/admin/realms"))
                .header("Authorization", "Bearer " + adminToken())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(realm))).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(201, response.statusCode(), response.body());
    }

    /** A password grant with a wrong password: refused as invalid_grant (401 before Keycloak 26.8, 400 after), LOGIN_ERROR for the event listeners. */
    private long failedLogin() throws Exception {
        String form = "grant_type=password&client_id=" + CLIENT + "&username=" + USER
                + "&password=" + URLEncoder.encode("wrong-password", StandardCharsets.UTF_8);
        long start = System.nanoTime();
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create(base() + "/realms/" + REALM + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .timeout(Duration.ofSeconds(60))
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
        long took = (System.nanoTime() - start) / 1_000_000;
        assertTrue(response.statusCode() == 400 || response.statusCode() == 401, response.body());
        assertTrue(response.body().contains("\"invalid_grant\""), response.body());
        return took;
    }

    private JsonNode awaitMessage(GenericContainer<?> mail) throws Exception {
        String url = mailApi(mail) + "/messages";
        long deadline = System.currentTimeMillis() + 15_000;
        while (System.currentTimeMillis() < deadline) {
            JsonNode body = getJson(url);
            if (body.path("messages").size() > 0) {
                return body.path("messages").get(0);
            }
            Thread.sleep(250);
        }
        throw new AssertionError("no mail reached the mail server");
    }

    private static String mailApi(GenericContainer<?> mail) {
        return "http://" + mail.getHost() + ":" + mail.getMappedPort(8025) + "/api/v1";
    }

    private JsonNode getJson(String url) throws IOException, InterruptedException {
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create(url)).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode());
        return json.readTree(response.body());
    }

    // ---- observing the database -------------------------------------------------------------

    private record Probe(long requestMillis, long longestIdleInTransactionMillis) {
    }

    /** Runs the failed login while polling Postgres for the longest "idle in transaction" connection. */
    private Probe observeFailedLogin() throws Exception {
        AtomicLong longestIdle = new AtomicLong();
        AtomicInteger samples = new AtomicInteger();
        AtomicReference<Throwable> pollerFailure = new AtomicReference<>();
        AtomicBoolean running = new AtomicBoolean(true);
        Thread poller = new Thread(() -> {
            try (Connection connection = DriverManager.getConnection(postgres.getJdbcUrl(), "keycloak", "keycloak");
                 Statement statement = connection.createStatement()) {
                while (running.get()) {
                    try (ResultSet rs = statement.executeQuery(
                            "select coalesce(max(extract(epoch from (now() - state_change)) * 1000), 0)::bigint "
                                    + "from pg_stat_activity where datname = 'keycloak' "
                                    + "and state = 'idle in transaction' and pid <> pg_backend_pid()")) {
                        rs.next();
                        longestIdle.accumulateAndGet(rs.getLong(1), Math::max);
                        samples.incrementAndGet();
                    }
                    Thread.sleep(200);
                }
            } catch (Exception e) {
                pollerFailure.set(e);
            }
        });
        poller.setDaemon(true);
        poller.start();
        try {
            long took = failedLogin();
            // One more look after the response, in case the connection is released late.
            Thread.sleep(500);
            running.set(false);
            poller.join(2_000);
            assertTrue(!poller.isAlive(), "Postgres poller did not stop");
            if (pollerFailure.get() != null) {
                throw new AssertionError("polling Postgres failed", pollerFailure.get());
            }
            assertTrue(samples.get() > 0, "Postgres was never sampled");
            return new Probe(took, longestIdle.get());
        } finally {
            running.set(false);
        }
    }

    // ---- a host that accepts TCP and never answers ------------------------------------------

    private static final class BlackHole implements AutoCloseable {
        private final ServerSocket server;
        private final List<Socket> held = new ArrayList<>();
        final java.util.concurrent.atomic.AtomicInteger connections = new java.util.concurrent.atomic.AtomicInteger();

        BlackHole() throws IOException {
            server = new ServerSocket(0, 50, InetAddress.getByName("0.0.0.0"));
            Thread acceptor = new Thread(() -> {
                try {
                    while (!server.isClosed()) {
                        Socket socket = server.accept();
                        synchronized (held) {
                            held.add(socket);
                        }
                        connections.incrementAndGet();
                    }
                } catch (IOException ignored) {
                    // closed
                }
            });
            acceptor.setDaemon(true);
            acceptor.start();
        }

        int port() {
            return server.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            server.close();
            synchronized (held) {
                for (Socket socket : held) {
                    socket.close();
                }
            }
        }
    }

    // ---- a listener whose queue is full, so new connections are never answered --------------

    private static final class FullBacklog implements AutoCloseable {
        private final ServerSocket server;
        private final List<Socket> queued = new ArrayList<>();

        FullBacklog() throws IOException {
            server = new ServerSocket(0, 1, InetAddress.getByName("0.0.0.0"));
            // Nothing calls accept, so connections pile up until the kernel stops answering new ones.
            for (int i = 0; i < 16; i++) {
                Socket socket = new Socket();
                try {
                    socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port()), 500);
                    queued.add(socket);
                } catch (IOException full) {
                    socket.close();
                    return;
                }
            }
            server.close();
            throw new IllegalStateException("the listener backlog never filled");
        }

        int port() {
            return server.getLocalPort();
        }

        boolean leavesNewConnectionsUnanswered() throws IOException {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port()), 500);
                return false;
            } catch (SocketTimeoutException expected) {
                return true;
            }
        }

        @Override
        public void close() throws IOException {
            for (Socket socket : queued) {
                socket.close();
            }
            server.close();
        }
    }
}
