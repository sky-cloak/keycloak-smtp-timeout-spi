package io.skycloak.keycloak.smtptimeout;

import jakarta.mail.Address;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.Multipart;
import jakarta.mail.Session;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeBodyPart;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.internet.MimeMultipart;
import jakarta.mail.internet.MimeUtility;
import org.jboss.logging.Logger;
import org.keycloak.common.Version;
import org.keycloak.common.enums.HostnameVerificationPolicy;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailSenderProvider;
import org.keycloak.email.EmailSenderProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.services.ServicesLogger;
import org.keycloak.truststore.JSSETruststoreConfigurator;
import org.keycloak.vault.VaultStringSecret;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import java.io.UnsupportedEncodingException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Sends realm mail the way Keycloak's default sender does, with connect, read and write
 * timeouts of at most {@link SmtpTimeouts#CAP_MILLIS} milliseconds each.
 *
 * <p>Keycloak 26.5 and later read timeouts from the realm settings, so their stock sender
 * gets a capped copy of those settings. Earlier releases hard-code their timeouts, so the
 * provider sends the mail and uses Keycloak's authenticators where available.
 *
 * <p>The own send path, the truststore setup and the address handling are adapted from
 * {@code org.keycloak.email.DefaultEmailSenderProvider} (Apache License 2.0) as of Keycloak 26.4,
 * and read the same realm settings, including {@code debug} and {@code allowutf8}.
 */
public class CappedEmailSenderProvider implements EmailSenderProvider {

    private static final Logger logger = Logger.getLogger(CappedEmailSenderProvider.class);
    private static final String SUPPORTED_SSL_PROTOCOLS = supportedSslProtocols();

    private static final String STOCK_SENDER_ID = "default";
    private static final boolean STOCK_READS_TIMEOUTS = stockReadsTimeouts(Version.VERSION);
    private static final Class<?> STOCK_AUTHENTICATOR = stockAuthenticatorType();
    private static final Method STOCK_VALIDATE = stockValidateMethod();

    private final KeycloakSession session;

    public CappedEmailSenderProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public void send(Map<String, String> config, UserModel user, String subject, String textBody, String htmlBody) throws EmailException {
        if (STOCK_READS_TIMEOUTS) {
            stockSender().send(capped(config), user, subject, textBody, htmlBody);
            return;
        }
        String address = user.getEmail();
        if (address == null) {
            throw new EmailException("No email address configured for the user");
        }
        send(config, address, subject, textBody, htmlBody);
    }

    @Override
    public void send(Map<String, String> config, String address, String subject, String textBody, String htmlBody) throws EmailException {
        if (STOCK_READS_TIMEOUTS) {
            stockSender().send(capped(config), address, subject, textBody, htmlBody);
            return;
        }
        Transport transport = null;
        try {
            Properties props = SmtpMailProperties.build(config);

            boolean auth = "true".equals(config.get("auth"));
            boolean secure = "true".equals(config.get("ssl")) || "true".equals(config.get("starttls"));
            if (secure || auth) {
                if (SUPPORTED_SSL_PROTOCOLS != null) {
                    props.put("mail.smtp.ssl.protocols", SUPPORTED_SSL_PROTOCOLS);
                }
                setupTruststore(props);
            }

            String from = config.get("from");
            if (from == null) {
                throw new EmailException("No sender address configured in the realm settings for emails");
            }
            if (STOCK_AUTHENTICATOR != null) {
                props.setProperty("mail.from", from);
                if ("token".equals(config.get("authType"))) {
                    props.setProperty("mail.smtp.auth.mechanisms", "XOAUTH2");
                }
            }
            String fromDisplayName = config.get("fromDisplayName");
            String replyTo = config.get("replyTo");
            String replyToDisplayName = config.get("replyToDisplayName");

            Session mailSession = Session.getInstance(props);

            Multipart multipart = new MimeMultipart("alternative");
            if (textBody != null) {
                MimeBodyPart textPart = new MimeBodyPart();
                textPart.setText(textBody, "UTF-8");
                multipart.addBodyPart(textPart);
            }
            if (htmlBody != null) {
                MimeBodyPart htmlPart = new MimeBodyPart();
                htmlPart.setContent(htmlBody, "text/html; charset=UTF-8");
                multipart.addBodyPart(htmlPart);
            }

            Message msg = new MimeMessage(mailSession);
            msg.setFrom(toInternetAddress(from, fromDisplayName));
            msg.setReplyTo(new Address[]{toInternetAddress(from, fromDisplayName)});
            if (replyTo != null && !replyTo.isBlank()) {
                msg.setReplyTo(new Address[]{toInternetAddress(replyTo, replyToDisplayName)});
            }
            msg.setHeader("To", address);
            msg.setSubject(MimeUtility.encodeText(subject, StandardCharsets.UTF_8.name(), null));
            msg.setContent(multipart);
            msg.saveChanges();
            msg.setSentDate(new Date());

            transport = mailSession.getTransport("smtp");
            if (STOCK_AUTHENTICATOR != null) {
                connectWithStockAuthenticator(config, transport, auth);
            } else if (auth) {
                try (VaultStringSecret secret = session.vault().getStringSecret(config.get("password"))) {
                    transport.connect(config.get("user"), secret.get().orElse(config.get("password")));
                }
            } else {
                transport.connect();
            }
            transport.sendMessage(msg, new InternetAddress[]{new InternetAddress(address)});
        } catch (EmailException e) {
            throw e;
        } catch (Exception e) {
            ServicesLogger.LOGGER.failedToSendEmail(e);
            throw new EmailException("Error when attempting to send the email to the server. More information is available in the server log.", e);
        } finally {
            if (transport != null) {
                try {
                    transport.close();
                } catch (MessagingException e) {
                    logger.warn("Failed to close transport", e);
                }
            }
        }
    }

    /**
     * Checks the settings the way the stock sender does on releases that have a check, and accepts
     * them on releases that do not.
     * The stock check only validates the from address and never connects to the mail server, so it
     * has no wait to cap.
     */
    public void validate(Map<String, String> config) throws EmailException {
        if (STOCK_VALIDATE == null) {
            return;
        }
        EmailSenderProvider stock = stockSender();
        try {
            STOCK_VALIDATE.invoke(stock, capped(config));
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof EmailException emailException) {
                throw emailException;
            }
            throw new EmailException("Error when validating the email settings", e.getCause());
        } catch (ReflectiveOperationException e) {
            throw new EmailException("Error when validating the email settings", e);
        }
    }

    static Map<String, String> capped(Map<String, String> config) {
        Map<String, String> copy = new HashMap<>(config);
        copy.put(SmtpTimeouts.CONNECT_KEY, Integer.toString(SmtpTimeouts.connectMillis(config)));
        copy.put(SmtpTimeouts.READ_KEY, Integer.toString(SmtpTimeouts.readMillis(config)));
        copy.put(SmtpTimeouts.WRITE_KEY, Integer.toString(SmtpTimeouts.writeMillis(config)));
        return copy;
    }

    private EmailSenderProvider stockSender() throws EmailException {
        return stockFactory().create(session);
    }

    private EmailSenderProviderFactory stockFactory() throws EmailException {
        EmailSenderProviderFactory factory = (EmailSenderProviderFactory) session.getKeycloakSessionFactory()
                .getProviderFactory(EmailSenderProvider.class, STOCK_SENDER_ID);
        if (factory == null) {
            throw new EmailException("The stock email sender is not available");
        }
        return factory;
    }

    void connectWithStockAuthenticator(Map<String, String> config, Transport transport, boolean auth)
            throws ReflectiveOperationException, EmailException {
        EmailSenderProviderFactory factory = stockFactory();
        Map<?, ?> authenticators = (Map<?, ?>) factory.getClass().getMethod("getEmailAuthenticators").invoke(factory);
        String authType = config.get("authType");
        String type;
        if (auth) {
            type = authType == null || authType.isBlank() ? "BASIC" : authType.toUpperCase(Locale.ROOT);
        } else {
            type = "NONE";
        }
        Object authenticator = authenticators.entrySet().stream()
                .filter(entry -> ((Enum<?>) entry.getKey()).name().equals(type))
                .map(Map.Entry::getValue)
                .findFirst()
                .orElseThrow(() -> new EmailException("The stock email authenticator is not available"));
        try {
            STOCK_AUTHENTICATOR.getMethod("connect", KeycloakSession.class, Map.class, Transport.class)
                    .invoke(authenticator, session, config, transport);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof EmailException emailException) {
                throw emailException;
            }
            throw e;
        }
    }

    static boolean stockReadsTimeouts(String version) {
        String[] parts = version.split("\\.", 3);
        if (parts.length < 2) {
            return false;
        }
        try {
            int major = Integer.parseInt(parts[0]);
            int minor = Integer.parseInt(parts[1]);
            return major > 26 || (major == 26 && minor >= 5);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static Class<?> stockAuthenticatorType() {
        try {
            return Class.forName("org.keycloak.email.EmailAuthenticator", false, CappedEmailSenderProvider.class.getClassLoader());
        } catch (ClassNotFoundException e) {
            return null;
        }
    }

    private static Method stockValidateMethod() {
        try {
            return EmailSenderProvider.class.getMethod("validate", Map.class);
        } catch (NoSuchMethodException e) {
            return null;
        }
    }

    private InternetAddress toInternetAddress(String email, String displayName) throws UnsupportedEncodingException, jakarta.mail.internet.AddressException, EmailException {
        if (email == null || email.trim().isEmpty()) {
            throw new EmailException("Please provide a valid address", null);
        }
        if (displayName == null || displayName.trim().isEmpty()) {
            return new InternetAddress(email);
        }
        return new InternetAddress(email, displayName, "utf-8");
    }

    private void setupTruststore(Properties props) {
        JSSETruststoreConfigurator configurator = new JSSETruststoreConfigurator(session);
        SSLSocketFactory factory = configurator.getSSLSocketFactory();
        if (factory != null) {
            props.put("mail.smtp.ssl.socketFactory", factory);
            if (configurator.getProvider().getPolicy() == HostnameVerificationPolicy.ANY) {
                props.setProperty("mail.smtp.ssl.trust", "*");
                props.put("mail.smtp.ssl.checkserveridentity", Boolean.FALSE.toString());
            } else {
                props.put("mail.smtp.ssl.checkserveridentity", Boolean.TRUE.toString());
            }
        }
    }

    private static String supportedSslProtocols() {
        try {
            String[] protocols = SSLContext.getDefault().getSupportedSSLParameters().getProtocols();
            if (protocols != null) {
                return String.join(" ", protocols);
            }
        } catch (Exception e) {
            logger.warn("Failed to get list of supported SSL protocols", e);
        }
        return null;
    }

    @Override
    public void close() {
    }
}
