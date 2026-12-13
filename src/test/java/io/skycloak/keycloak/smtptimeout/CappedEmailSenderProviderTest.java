package io.skycloak.keycloak.smtptimeout;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class CappedEmailSenderProviderTest {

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
}
