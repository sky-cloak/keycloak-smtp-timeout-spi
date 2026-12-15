package io.skycloak.keycloak.smtptimeout;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;

class SmtpMailPropertiesTest {

    @Test
    void realmWithNoTimeoutsGetsTheCapOnAllThree() {
        Properties props = SmtpMailProperties.build(Map.of("host", "smtp.example.org", "from", "a@example.org"));
        assertEquals("5000", props.getProperty("mail.smtp.connectiontimeout"));
        assertEquals("5000", props.getProperty("mail.smtp.timeout"));
        assertEquals("5000", props.getProperty("mail.smtp.writetimeout"));
    }

    @Test
    void shorterRealmTimeoutsAreKeptAndLongerOnesCapped() {
        Properties props = SmtpMailProperties.build(Map.of(
                "connectionTimeout", "1000", "timeout", "30000", "writeTimeout", "2500"));
        assertEquals("1000", props.getProperty("mail.smtp.connectiontimeout"));
        assertEquals("5000", props.getProperty("mail.smtp.timeout"));
        assertEquals("2500", props.getProperty("mail.smtp.writetimeout"));
    }

    @Test
    void connectionSettingsPassThroughUnchanged() {
        Properties props = SmtpMailProperties.build(Map.of(
                "host", "smtp.example.org", "port", "587", "auth", "true",
                "ssl", "true", "starttls", "true", "envelopeFrom", "bounce@example.org"));
        assertEquals("smtp.example.org", props.getProperty("mail.smtp.host"));
        assertEquals("587", props.getProperty("mail.smtp.port"));
        assertEquals("true", props.getProperty("mail.smtp.auth"));
        assertEquals("true", props.getProperty("mail.smtp.ssl.enable"));
        assertEquals("true", props.getProperty("mail.smtp.starttls.enable"));
        assertEquals("bounce@example.org", props.getProperty("mail.smtp.from"));
    }

    @Test
    void unsetSwitchesStayUnset() {
        Properties props = SmtpMailProperties.build(Map.of("host", "smtp.example.org", "auth", "false"));
        assertNull(props.getProperty("mail.smtp.auth"));
        assertNull(props.getProperty("mail.smtp.ssl.enable"));
        assertNull(props.getProperty("mail.smtp.starttls.enable"));
        assertNull(props.getProperty("mail.smtp.port"));
    }

    @Test
    void debugAndUtf8SwitchesAreCarriedOver() {
        Properties props = SmtpMailProperties.build(Map.of("host", "smtp.example.org", "debug", "true", "allowutf8", "true"));
        assertEquals("true", props.getProperty("mail.debug"));
        assertEquals("true", props.getProperty("mail.mime.allowutf8"));
        assertNull(SmtpMailProperties.build(Map.of("host", "smtp.example.org")).getProperty("mail.debug"));
    }
}
