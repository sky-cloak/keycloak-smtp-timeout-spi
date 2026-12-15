package io.skycloak.keycloak.smtptimeout;

import java.util.Map;
import java.util.Properties;

/**
 * Builds the Jakarta Mail properties for a realm's SMTP settings. Host, port, TLS, STARTTLS,
 * auth and the envelope sender are read exactly as Keycloak's own sender reads them; only
 * the three timeouts differ.
 */
final class SmtpMailProperties {

    private SmtpMailProperties() {
    }

    static Properties build(Map<String, String> config) {
        Properties props = new Properties();

        if (config.containsKey("host")) {
            props.setProperty("mail.smtp.host", config.get("host"));
        }
        if (config.get("port") != null) {
            props.setProperty("mail.smtp.port", config.get("port"));
        }
        if ("true".equals(config.get("auth"))) {
            props.setProperty("mail.smtp.auth", "true");
        }
        if ("true".equals(config.get("ssl"))) {
            props.setProperty("mail.smtp.ssl.enable", "true");
        }
        if ("true".equals(config.get("starttls"))) {
            props.setProperty("mail.smtp.starttls.enable", "true");
        }

        if ("true".equals(config.get("debug"))) {
            props.setProperty("mail.debug", "true");
        }
        if ("true".equals(config.get("allowutf8"))) {
            props.setProperty("mail.mime.allowutf8", "true");
        }

        props.setProperty("mail.smtp.connectiontimeout", Integer.toString(SmtpTimeouts.connectMillis(config)));
        props.setProperty("mail.smtp.timeout", Integer.toString(SmtpTimeouts.readMillis(config)));
        props.setProperty("mail.smtp.writetimeout", Integer.toString(SmtpTimeouts.writeMillis(config)));

        String envelopeFrom = config.get("envelopeFrom");
        if (envelopeFrom != null && !envelopeFrom.isBlank()) {
            props.setProperty("mail.smtp.from", envelopeFrom);
        }
        return props;
    }
}
