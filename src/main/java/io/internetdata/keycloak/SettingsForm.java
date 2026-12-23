package io.internetdata.keycloak;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import org.keycloak.provider.ProviderConfigProperty;

/** The settings as the admin console draws them, the same for the login step and the sign-up step. */
final class SettingsForm {
    private static final List<String> ACTIONS = List.of("allow", "otp", "deny");

    private final String subject;
    private final String otp;

    /**
     * @param subject what the step judges, such as "a login"
     * @param otp what choosing 'otp' does there, as the end of a sentence
     */
    SettingsForm(String subject, String otp) {
        this.subject = subject;
        this.otp = otp;
    }

    List<ProviderConfigProperty> properties() {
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
                "'block' matches " + subject + " from a country listed. 'allow' matches one from any country that "
                        + "isn't. One whose country isn't known matches neither.",
                Settings.MODE_BLOCK, List.of(Settings.MODE_BLOCK, Settings.MODE_ALLOW)));
        properties.add(action(Judge.Rule.COUNTRY, "When the country matches", "from a country matched"));
        properties.add(text(Settings.ASNS, "Networks", "AS numbers, separated by commas, such as AS9009, AS212238."));
        properties.add(action(Judge.Rule.ASN, "When the network is listed", "from a network listed"));
        properties.add(new ProviderConfigProperty(Settings.COMPANIES, "Companies",
                "The companies whose addresses match, each by its domain or its whole name, such as example.com or "
                        + "Example, Inc. On a paid plan.",
                ProviderConfigProperty.MULTIVALUED_STRING_TYPE, null));
        properties.add(action(Judge.Rule.COMPANY, "When the company is listed", "from a company listed"));

        for (Judge.Rule rule : Judge.Rule.values()) {
            if (rule.isSignal()) {
                properties.add(action(rule, "Through " + rule.label, "through " + rule.label));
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

    private ProviderConfigProperty action(Judge.Rule rule, String label, String where) {
        return choice(Settings.actionKey(rule), label,
                "What happens to " + subject + " " + where + ". 'otp' " + otp + ".",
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
}
