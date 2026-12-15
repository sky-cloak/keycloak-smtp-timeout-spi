package io.skycloak.keycloak.smtptimeout;

import org.keycloak.Config;
import org.keycloak.email.EmailSenderProvider;
import org.keycloak.email.EmailSenderProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Registers the capped sender. Its {@link #order()} is higher than Keycloak's own "default"
 * sender, so it is the one used without any {@code --spi-email-sender-provider} setting.
 */
public class CappedEmailSenderProviderFactory implements EmailSenderProviderFactory {

    public static final String PROVIDER_ID = "skycloak-smtp-timeout";

    @Override
    public EmailSenderProvider create(KeycloakSession session) {
        return new CappedEmailSenderProvider(session);
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public int order() {
        return 100;
    }
}
