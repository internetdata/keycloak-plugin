package io.internetdata.keycloak;

import java.util.List;

import org.keycloak.Config;
import org.keycloak.authentication.AuthenticationFlowCallbackFactory;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public final class InternetDataAuthenticatorFactory
        implements AuthenticatorFactory, AuthenticationFlowCallbackFactory {
    public static final String ID = "internetdata-check";

    private static final InternetDataAuthenticator SINGLETON = new InternetDataAuthenticator();
    private static final AuthenticationExecutionModel.Requirement[] CHOICES = {
        AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED,
    };
    private static final SettingsForm FORM = new SettingsForm("a login",
            "marks it for the 'InternetData: Rule Requires OTP' condition, which runs OTP in a conditional sub-flow");

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getDisplayType() {
        return "InternetData: Check the Address";
    }

    @Override
    public String getReferenceCategory() {
        return "internetdata";
    }

    @Override
    public String getHelpText() {
        return "Looks up the address a login comes from with InternetData, and denies it, requires OTP for it, or lets "
                + "it through, by its country, its network, its company and what the address is.";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return FORM.properties();
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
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
}
