package io.internetdata.keycloak;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import io.internetdata.Result;
import io.internetdata.middleware.Condition;
import io.internetdata.model.Company;

/**
 * What a login or a sign-up from one address gets: for each rule the address matches, the action the realm set for
 * it, and the strongest of those wins (deny, then OTP, then allow). A field the key's answers leave out is unknown,
 * never false, so a rule that needs it matches nothing. A private or reserved address matches nothing either, and a
 * bot whose operator vouches for the address, such as Googlebot, is always let through.
 */
final class Judge {
    enum Action { ALLOW, OTP, DENY }

    enum Rule {
        VPN("vpn", "a VPN", Action.ALLOW, "is_vpn"),
        // Read by its name in the answer, so ISP proxies count from the SDK release that keeps is_ispproxy, which
        // 4.0.0 drops.
        PROXY("proxy", "a proxy", Action.ALLOW,
                "is_resproxy", "is_dcproxy", "is_ispproxy", "is_mobproxy", "is_pubproxy"),
        TOR("tor", "Tor", Action.DENY, "is_tor"),
        RELAY("relay", "a privacy relay", Action.ALLOW, "is_relay"),
        HOSTING("hosting", "a hosting network", Action.ALLOW, "is_hosting"),
        SMTP("smtp", "a mail server", Action.ALLOW, "is_smtp"),
        COUNTRY("country", "your country", Action.DENY),
        ASN("asn", "your network", Action.DENY),
        COMPANY("company", "your network", Action.DENY);

        final String key;
        final String label;
        final Action byDefault;
        private final List<Map<String, Object>> flags;

        Rule(String key, String label, Action byDefault, String... flags) {
            this.key = key;
            this.label = label;
            this.byDefault = byDefault;
            this.flags = Stream.of(flags).map(flag -> Map.<String, Object>of(flag, true)).toList();
        }

        /** Whether it asks what the address is, rather than whether the realm listed its country, network or company. */
        boolean isSignal() {
            return !flags.isEmpty();
        }
    }

    /**
     * What one lookup came to: the action, the rule behind it (null for {@code ALLOW}), every rule matched, and every
     * rule the realm acts on that this answer can't decide.
     */
    record Verdict(Action action, Rule because, List<Rule> matched, List<Rule> unanswered) {
        String matchedKeys() {
            return String.join(",", matched.stream().map(rule -> rule.key).toList());
        }
    }

    private Judge() {
    }

    static Map<Rule, Action> defaults() {
        Map<Rule, Action> actions = new EnumMap<>(Rule.class);
        for (Rule rule : Rule.values()) {
            actions.put(rule, rule.byDefault);
        }
        return actions;
    }

    static Verdict judge(Result result, Settings settings) {
        if (result.isBogon()) {
            return new Verdict(Action.ALLOW, null, List.of(), List.of());
        }
        List<Rule> matched = new ArrayList<>();
        List<Rule> unanswered = new ArrayList<>();
        for (Rule rule : Rule.values()) {
            if (matches(rule, result, settings)) {
                matched.add(rule);
            } else if (settings.actsOn(rule) && !answers(rule, result)) {
                unanswered.add(rule);
            }
        }
        Action strongest = Action.ALLOW;
        Rule because = null;
        if (!vouchedFor(result)) {
            for (Rule rule : matched) {
                Action action = settings.actions().get(rule);
                if (action.compareTo(strongest) > 0) {
                    strongest = action;
                    because = rule;
                }
            }
        }
        return new Verdict(strongest, because, List.copyOf(matched), List.copyOf(unanswered));
    }

    private static boolean matches(Rule rule, Result result, Settings settings) {
        return switch (rule) {
            case COUNTRY -> settings.countries().refuse(result.location().getCountry());
            case ASN -> settings.asns().contains(result.asn().getAsn());
            case COMPANY -> result.company().filter(company -> named(company, settings)).isPresent();
            // iCloud Private Relay and company gateways run on hosting networks: a relay is judged as a relay alone.
            case HOSTING -> !result.isRelay() && Condition.matches(rule.flags, result);
            default -> Condition.matches(rule.flags, result);
        };
    }

    private static boolean named(Company company, Settings settings) {
        return Stream.of(company.getDomain(), company.getName())
                .anyMatch(name -> name != null && settings.companies().contains(Settings.fold(name)));
    }

    // Whether the answer holds what the rule reads. Every answer holds the country and the AS.
    private static boolean answers(Rule rule, Result result) {
        if (rule == Rule.COMPANY) {
            return result.company().isPresent();
        }
        return !rule.isSignal() || Condition.missingMembers(rule.flags, result).size() < rule.flags.size();
    }

    private static boolean vouchedFor(Result result) {
        return result.bot().map(bot -> Boolean.TRUE.equals(bot.getVerified())).orElse(false);
    }
}
