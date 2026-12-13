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
import java.nio.charset.StandardCharsets;
import java.lang.reflect.InvocationTargetException;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

/**
 * Sends realm mail the way Keycloak's default sender does, with connect, read and write
 * timeouts of at most {@link SmtpTimeouts#CAP_MILLIS} milliseconds each.
 *
 * <p>Keycloak releases that read the three timeouts from the realm settings (those with the
 * {@code EmailAuthenticator} SPI, which also brings token authentication) are wrapped: the stock
 * sender gets the realm settings with the timeouts capped, so everything else it does stays as it is.
 * Earlier releases fix the timeouts at 10 seconds, set no write timeout and have no hook to change
 * them, so the send is reproduced here instead.
 */
public class CappedEmailSenderProvider implements EmailSenderProvider {

    private static final Logger logger = Logger.getLogger(CappedEmailSenderProvider.class);
    private static final String SUPPORTED_SSL_PROTOCOLS = supportedSslProtocols();

    private static final String STOCK_SENDER_ID = "default";
    private static final boolean STOCK_READS_TIMEOUTS = isPresent("org.keycloak.email.EmailAuthenticator");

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
            if (auth) {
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
     */
    public void validate(Map<String, String> config) throws EmailException {
        if (!STOCK_READS_TIMEOUTS) {
            return;
        }
        EmailSenderProvider stock = stockSender();
        try {
            stock.getClass().getMethod("validate", Map.class).invoke(stock, config);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof EmailException) {
                throw (EmailException) e.getCause();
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
        EmailSenderProviderFactory factory = (EmailSenderProviderFactory) session.getKeycloakSessionFactory()
                .getProviderFactory(EmailSenderProvider.class, STOCK_SENDER_ID);
        if (factory == null) {
            throw new EmailException("The stock email sender is not available");
        }
        return factory.create(session);
    }

    private static boolean isPresent(String className) {
        try {
            Class.forName(className, false, CappedEmailSenderProvider.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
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
