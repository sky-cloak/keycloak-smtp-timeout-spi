package io.skycloak.keycloak.smtptimeout;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.mail.Transport;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.common.Version;
import org.keycloak.email.DefaultEmailSenderProviderFactory;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailSenderProvider;
import org.keycloak.email.EmailSenderProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.UserModel;

class CappedEmailSenderProviderTest {

    private static final Map<String, String> SMTP = Map.of(
            "host", "mail.example.test", "authType", "token", "timeout", "60000", "connectionTimeout", "2000");
    private static final Map<String, String> CAPPED_SMTP = Map.of(
            "host", "mail.example.test", "authType", "token", "timeout", "5000", "connectionTimeout", "2000", "writeTimeout", "5000");

    @Test
    void cappedFillsMissingTimeoutsAndLowersLongOnes() {
        Map<String, String> config = new HashMap<>();
        config.put("host", "mail.example.test");
        config.put("timeout", "60000");
        config.put("connectionTimeout", "2000");

        Map<String, String> capped = CappedEmailSenderProvider.capped(config);

        assertEquals("5000", capped.get("timeout"));
        assertEquals("2000", capped.get("connectionTimeout"));
        assertEquals("5000", capped.get("writeTimeout"));
    }

    @Test
    void cappedLeavesOtherSettingsAndTheRealmMapAlone() {
        Map<String, String> config = new HashMap<>();
        config.put("host", "mail.example.test");
        config.put("authType", "token");

        Map<String, String> capped = CappedEmailSenderProvider.capped(config);

        assertEquals("mail.example.test", capped.get("host"));
        assertEquals("token", capped.get("authType"));
        assertEquals(2, config.size());
    }

    @Test
    void stockSenderReadsRealmTimeoutsStartingWithKeycloak265() {
        assertFalse(CappedEmailSenderProvider.stockReadsTimeouts("25.0.6"));
        assertFalse(CappedEmailSenderProvider.stockReadsTimeouts("26.2.0"));
        assertFalse(CappedEmailSenderProvider.stockReadsTimeouts("26.4.7"));
        assertTrue(CappedEmailSenderProvider.stockReadsTimeouts("26.5.0"));
        assertTrue(CappedEmailSenderProvider.stockReadsTimeouts("26.8.2"));
    }

    @Test
    @EnabledIf("usesStockSender")
    void bothSendMethodsPassCappedSettingsAndMessageToTheStockSender() throws EmailException {
        AtomicReference<Object[]> call = new AtomicReference<>();
        EmailSenderProvider stock = stub(EmailSenderProvider.class, (proxy, method, args) -> {
            assertEquals("send", method.getName());
            call.set(args);
            return null;
        });
        CappedEmailSenderProvider provider = new CappedEmailSenderProvider(sessionWith(new StockFactory(stock, Map.of())));
        UserModel user = stub(UserModel.class, (proxy, method, args) -> {
            throw new AssertionError(method);
        });

        provider.send(SMTP, user, "Subject", "Text", "<p>HTML</p>");
        assertSend(call.getAndSet(null), user);
        String address = "recipient@example.test";
        provider.send(SMTP, address, "Subject", "Text", "<p>HTML</p>");
        assertSend(call.get(), address);
    }

    @Test
    @EnabledIf("usesStockSender")
    void validationPassesCappedSettingsToTheStockSender() throws EmailException {
        AtomicReference<Object> config = new AtomicReference<>();
        EmailSenderProvider stock = stub(EmailSenderProvider.class, (proxy, method, args) -> {
            assertEquals("validate", method.getName());
            config.set(args[0]);
            return null;
        });
        CappedEmailSenderProvider provider = new CappedEmailSenderProvider(sessionWith(new StockFactory(stock, Map.of())));

        provider.validate(SMTP);

        assertEquals(CAPPED_SMTP, config.get());
    }

    @Test
    @EnabledIf("usesStockSender")
    void aMissingStockFactoryRaisesAnEmailException() {
        CappedEmailSenderProvider provider = new CappedEmailSenderProvider(sessionWith(null));

        assertThrows(EmailException.class, () -> provider.send(SMTP, "recipient@example.test", "Subject", "Text", null));
    }

    @Test
    @EnabledIf("usesStockAuthenticator")
    void stockAuthenticatorMethodsMatchTheSignaturesUsedByTheProvider() throws Exception {
        assertEquals(Map.class, DefaultEmailSenderProviderFactory.class.getMethod("getEmailAuthenticators").getReturnType());
        Class<?> authenticatorType = Class.forName("org.keycloak.email.EmailAuthenticator");
        assertEquals(void.class, authenticatorType.getMethod("connect",
                KeycloakSession.class, Map.class, Transport.class).getReturnType());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   "})
    @EnabledIf("usesStockAuthenticator")
    void blankAuthTypeUsesTheBasicAuthenticator(String authType) throws Exception {
        Class<?> authenticatorType = Class.forName("org.keycloak.email.EmailAuthenticator");
        AtomicReference<Object> forwardedConfig = new AtomicReference<>();
        Object authenticator = stub(authenticatorType, (proxy, method, args) -> {
            assertEquals("connect", method.getName());
            forwardedConfig.set(args[1]);
            return null;
        });
        KeycloakSession session = sessionWith(new StockFactory(null, Map.of(AuthType.BASIC, authenticator)));
        Map<String, String> config = Map.of("auth", "true", "authType", authType);

        new CappedEmailSenderProvider(session).connectWithStockAuthenticator(config, null, true);

        assertSame(config, forwardedConfig.get());
    }

    @Test
    @EnabledIf("usesStockAuthenticator")
    void theCappedSenderUsesKeycloaksTokenAuthenticatorOnOlderReleases() throws Exception {
        Class<?> authenticatorType = Class.forName("org.keycloak.email.EmailAuthenticator");
        AtomicReference<Object[]> call = new AtomicReference<>();
        Object authenticator = stub(authenticatorType, (proxy, method, args) -> {
            assertEquals("connect", method.getName());
            call.set(args);
            return null;
        });
        KeycloakSession session = sessionWith(new StockFactory(null, Map.of(AuthType.TOKEN, authenticator)));

        new CappedEmailSenderProvider(session).connectWithStockAuthenticator(SMTP, null, true);

        assertSame(session, call.get()[0]);
        assertSame(SMTP, call.get()[1]);
    }

    static boolean usesStockSender() {
        return CappedEmailSenderProvider.stockReadsTimeouts(Version.VERSION);
    }

    static boolean usesStockAuthenticator() {
        return Version.VERSION.matches("26\\.[234]\\..*");
    }

    private static void assertSend(Object[] call, Object recipient) {
        assertEquals(CAPPED_SMTP, call[0]);
        assertSame(recipient, call[1]);
        assertEquals("Subject", call[2]);
        assertEquals("Text", call[3]);
        assertEquals("<p>HTML</p>", call[4]);
    }

    private static KeycloakSession sessionWith(EmailSenderProviderFactory stockFactory) {
        KeycloakSessionFactory factory = stub(KeycloakSessionFactory.class, (proxy, method, args) -> {
            assertEquals("getProviderFactory", method.getName());
            assertEquals(EmailSenderProvider.class, args[0]);
            assertEquals("default", args[1]);
            return stockFactory;
        });
        return stub(KeycloakSession.class, (proxy, method, args) -> {
            assertEquals("getKeycloakSessionFactory", method.getName());
            return factory;
        });
    }

    private static <T> T stub(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }

    private enum AuthType {
        BASIC,
        TOKEN
    }

    static class StockFactory extends CappedEmailSenderProviderFactory {
        private final EmailSenderProvider sender;
        private final Map<?, ?> authenticators;

        StockFactory(EmailSenderProvider sender, Map<?, ?> authenticators) {
            this.sender = sender;
            this.authenticators = authenticators;
        }

        @Override
        public String getId() {
            return "default";
        }

        @Override
        public EmailSenderProvider create(KeycloakSession session) {
            return sender;
        }

        public Map<?, ?> getEmailAuthenticators() {
            return authenticators;
        }
    }
}
