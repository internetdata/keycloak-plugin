package io.internetdata.keycloak;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public final class InternetDataAuthenticatorFactory implements AuthenticatorFactory {
    public static final String ID = "internetdata-check";

    private static final InternetDataAuthenticator SINGLETON = new InternetDataAuthenticator();
    private static final AuthenticationExecutionModel.Requirement[] CHOICES = {
        AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED,
    };
    private static final List<String> ACTIONS = List.of("allow", "otp", "deny");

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
        return "Looks up the address a login or a sign-up comes from with InternetData, and denies it, requires OTP "
                + "for it, or lets it through, by its country, its network, its company and what the address is.";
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
        List<ProviderConfigProperty> properties = new ArrayList<>();
        ProviderConfigProperty key = new ProviderConfigProperty(Settings.API_KEY, "API key",
                "Your InternetData API key, from app.internetdata.io/api/keys: a free key, with no card. It checks "
                        + "countries, networks, Tor and privacy relays. The other rules need a paid plan.",
                ProviderConfigProperty.PASSWORD, null);
        key.setSecret(true);
        properties.add(key);

        properties.add(text(Settings.COUNTRIES, "Countries",
                "Two-letter country codes, separated by commas, such as CU, IR, KP."));
        properties.add(choice(Settings.COUNTRIES_MODE, "Use the countries as",
                "'block' matches a login from a country listed. 'allow' matches one from any country that isn't. A "
                        + "login whose country isn't known matches neither.",
                Settings.MODE_BLOCK, List.of(Settings.MODE_BLOCK, Settings.MODE_ALLOW)));
        properties.add(action(Judge.Rule.COUNTRY, "When the country matches", "a login or a sign-up from a country matched"));
        properties.add(text(Settings.ASNS, "Networks",
                "AS numbers, separated by commas, such as AS9009, AS212238."));
        properties.add(action(Judge.Rule.ASN, "When the network is listed", "a login or a sign-up from a network listed"));
        properties.add(new ProviderConfigProperty(Settings.COMPANIES, "Companies",
                "The companies whose addresses match, each by its domain or its whole name, such as example.com or "
                        + "Example, Inc. On a paid plan.",
                ProviderConfigProperty.MULTIVALUED_STRING_TYPE, null));
        properties.add(action(Judge.Rule.COMPANY, "When the company is listed", "a login or a sign-up from a company listed"));

        for (Judge.Rule rule : Judge.Rule.values()) {
            if (rule.isSignal()) {
                properties.add(action(rule, "Through " + rule.label, "a login or a sign-up through " + rule.label));
            }
        }

        properties.add(text(Settings.DENY_MESSAGE, "Denial message",
                "What a denied user sees, {signal} naming why. Left blank, it's \"" + Settings.SIGNAL_MESSAGE
                        + "\", or \"" + Settings.LISTED_MESSAGE + "\" for a country, a network or a company."));
        properties.add(new ProviderConfigProperty(Settings.CACHE_MINUTES, "Cache minutes",
                "How long an address's answer is reused on this node; 0 looks up every time.",
                ProviderConfigProperty.STRING_TYPE, "60"));
        return properties;
    }

    private static ProviderConfigProperty action(Judge.Rule rule, String label, String what) {
        return choice(Settings.actionKey(rule), label, "What happens to " + what + ". 'otp' marks it for the "
                + "'InternetData: Rule Requires OTP' condition, which runs OTP in a conditional sub-flow.",
                rule.byDefault.name().toLowerCase(Locale.ROOT), ACTIONS);
    }

    private static ProviderConfigProperty choice(String name, String label, String help, String value,
            List<String> options) {
        ProviderConfigProperty property =
                new ProviderConfigProperty(name, label, help, ProviderConfigProperty.LIST_TYPE, value);
        property.setOptions(options);
        return property;
    }

    private static ProviderConfigProperty text(String name, String label, String help) {
        return new ProviderConfigProperty(name, label, help, ProviderConfigProperty.STRING_TYPE, null);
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
