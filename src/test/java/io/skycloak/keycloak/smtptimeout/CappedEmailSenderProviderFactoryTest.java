package io.skycloak.keycloak.smtptimeout;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ServiceLoader;
import org.junit.jupiter.api.Test;
import org.keycloak.email.EmailSenderProviderFactory;

class CappedEmailSenderProviderFactoryTest {

    @Test
    void isRegisteredThroughServiceLoader() {
        boolean found = ServiceLoader.load(EmailSenderProviderFactory.class).stream()
                .anyMatch(p -> p.type() == CappedEmailSenderProviderFactory.class);
        assertTrue(found);
    }

    @Test
    void outranksTheDefaultSenderSoNoSpiConfigIsNeeded() {
        // Keycloak's own "default" sender has order 0; the highest order wins when none is configured.
        assertTrue(new CappedEmailSenderProviderFactory().order() > 0);
        assertEquals("skycloak-smtp-timeout", new CappedEmailSenderProviderFactory().getId());
    }
}
