package io.internetdata.keycloak;

import java.time.Duration;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.keycloak.models.AuthenticatorConfigModel;

/**
 * One execution's configuration, as the realm's admin set it, with a default for every blank. A value it can't use is
 * logged once and matches no one, so a typing slip never locks anyone out.
 */
record Settings(String apiKey, Map<Judge.Rule, Judge.Action> actions, Countries countries, Set<Long> asns,
        Set<String> companies, String denyMessage, Duration cacheTtl) {

    static final String API_KEY = "api_key";
    static final String COUNTRIES = "countries";
    static final String COUNTRIES_MODE = "countries_mode";
    static final String ASNS = "asns";
    static final String COMPANIES = "companies";
    static final String DENY_MESSAGE = "deny_message";
    static final String CACHE_MINUTES = "cache_minutes";

    static final String MODE_BLOCK = "block";
    static final String MODE_ALLOW = "allow";

    static final String SIGNAL_MESSAGE = "Access through {signal} isn't allowed here. Try again without it.";
    static final String LISTED_MESSAGE = "Access from {signal} isn't allowed here.";

    private static final long DEFAULT_CACHE_MINUTES = 60;
    private static final long MAX_CACHE_MINUTES = Duration.ofDays(365).toMinutes();
    private static final Pattern ASN = Pattern.compile("(?i)(?:AS)?([1-9][0-9]{0,9})");
    private static final Set<String> COUNTRY_CODES = countryCodes();
    /** Codes people write for a country whose ISO 3166-1 one is another. */
    private static final Map<String, String> COUNTRY_ALIASES = Map.of("UK", "GB", "EL", "GR");
    // How Keycloak joins the values of a multivalued setting.
    private static final Pattern VALUES = Pattern.compile("##");
    private static final Pattern LIST = Pattern.compile("[\\s,]+|##");

    /** The countries listed, and whether they are the ones refused or the only ones let in. */
    record Countries(Set<String> codes, boolean onlyThese) {
        static final Countries NONE = new Countries(Set.of(), false);

        /** A country that isn't known is on neither side of a list, and a list with nothing on it refuses no one. */
        boolean refuse(String country) {
            if (codes.isEmpty() || country == null || country.isEmpty()) {
                return false;
            }
            return codes.contains(country) != onlyThese;
        }
    }

    static String actionKey(Judge.Rule rule) {
        return rule.key + "_action";
    }

    static Settings from(AuthenticatorConfigModel model) {
        Map<String, String> config = model == null || model.getConfig() == null ? Map.of() : model.getConfig();
        Map<Judge.Rule, Judge.Action> actions = Judge.defaults();
        for (Judge.Rule rule : Judge.Rule.values()) {
            String value = config.get(actionKey(rule));
            if (!blank(value)) {
                try {
                    actions.put(rule, Judge.Action.valueOf(value.trim().toUpperCase(Locale.ROOT)));
                } catch (IllegalArgumentException e) {
                    Notices.unusable(actionKey(rule), value, "allow, otp or deny", "so the default stands");
                }
            }
        }
        return new Settings(
                blank(config.get(API_KEY)) ? null : config.get(API_KEY).trim(),
                actions,
                countries(config.get(COUNTRIES), config.get(COUNTRIES_MODE)),
                asns(config.get(ASNS)),
                companies(config.get(COMPANIES)),
                blank(config.get(DENY_MESSAGE)) ? null : config.get(DENY_MESSAGE).trim(),
                Duration.ofMinutes(cacheMinutes(config.get(CACHE_MINUTES))));
    }

    /** Whether the realm does anything with an address that matches the rule. */
    boolean actsOn(Judge.Rule rule) {
        boolean listed = switch (rule) {
            case COUNTRY -> !countries.codes().isEmpty();
            case ASN -> !asns.isEmpty();
            case COMPANY -> !companies.isEmpty();
            default -> true;
        };
        return listed && actions.get(rule) != Judge.Action.ALLOW;
    }

    /** What a denied user reads: the realm's own sentence, or one that suits the rule. */
    String denial(Judge.Rule rule) {
        String message = denyMessage != null ? denyMessage : rule.isSignal() ? SIGNAL_MESSAGE : LISTED_MESSAGE;
        return message.replace("{signal}", rule.label);
    }

    /** A company's name or domain as both sides of the comparison are written. */
    static String fold(String name) {
        return name.trim().toLowerCase(Locale.ROOT);
    }

    private static Countries countries(String text, String mode) {
        String use = blank(mode) ? MODE_BLOCK : mode.trim().toLowerCase(Locale.ROOT);
        if (!use.equals(MODE_BLOCK) && !use.equals(MODE_ALLOW)) {
            Notices.unusable(COUNTRIES_MODE, mode, "block or allow", "so no country matches");
            return Countries.NONE;
        }
        Set<String> codes = new HashSet<>();
        for (String entry : split(LIST, text)) {
            String written = entry.toUpperCase(Locale.ROOT);
            String code = COUNTRY_ALIASES.getOrDefault(written, written);
            if (COUNTRY_CODES.contains(code)) {
                codes.add(code);
            } else if (use.equals(MODE_ALLOW)) {
                // Left out of the only countries let in, the one meant here would be turned away.
                Notices.unusable(COUNTRIES, entry, "a two-letter country code", "so no country matches");
                return Countries.NONE;
            } else {
                Notices.unusable(COUNTRIES, entry, "a two-letter country code", "so it is left out");
            }
        }
        return new Countries(codes, use.equals(MODE_ALLOW));
    }

    private static Set<Long> asns(String text) {
        Set<Long> numbers = new HashSet<>();
        for (String entry : split(LIST, text)) {
            Matcher asn = ASN.matcher(entry);
            if (asn.matches()) {
                numbers.add(Long.valueOf(asn.group(1)));
            } else {
                Notices.unusable(ASNS, entry, "an AS number, such as AS9009", "so it is left out");
            }
        }
        return numbers;
    }

    // A company's name can hold a comma, so its values are told apart by Keycloak's own separator alone.
    private static Set<String> companies(String text) {
        Set<String> names = new HashSet<>();
        for (String entry : split(VALUES, text)) {
            names.add(fold(entry));
        }
        return names;
    }

    private static long cacheMinutes(String text) {
        if (blank(text)) {
            return DEFAULT_CACHE_MINUTES;
        }
        try {
            return Math.max(0, Math.min(MAX_CACHE_MINUTES, Long.parseLong(text.trim())));
        } catch (NumberFormatException e) {
            Notices.unusable(CACHE_MINUTES, text, "a whole number of minutes", "so the default stands");
            return DEFAULT_CACHE_MINUTES;
        }
    }

    private static List<String> split(Pattern separator, String text) {
        return text == null ? List.of() : separator.splitAsStream(text).filter(entry -> !blank(entry)).toList();
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }

    // ISO 3166-1's, and XK, Kosovo's code in the answers, though ISO assigns it none.
    private static Set<String> countryCodes() {
        Set<String> codes = new HashSet<>(Arrays.asList(Locale.getISOCountries()));
        codes.add("XK");
        return codes;
    }
}
