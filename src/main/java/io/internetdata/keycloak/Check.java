package io.internetdata.keycloak;

import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.keycloak.common.ClientConnection;
import org.keycloak.events.EventBuilder;
import org.keycloak.sessions.AuthenticationSessionModel;

import io.internetdata.ErrorKind;
import io.internetdata.InternetDataException;
import io.internetdata.Result;

/**
 * One address looked up and judged, for the login step and the sign-up step alike. What the lookup said and what came
 * of it go on the event as details. Any failure of the lookup lets the user through: a lookup never locks anyone out.
 */
final class Check {
    private static final String ACTION = "internetdata_action";
    private static final String MATCHED = "internetdata_matched";
    private static final String COUNTRY = "internetdata_country";
    private static final String NETWORK = "internetdata_network";
    private static final String COMPANY = "internetdata_company";
    private static final String ERROR = "internetdata_error";
    private static final List<String> DETAILS = List.of(ACTION, MATCHED, COUNTRY, NETWORK, COMPANY, ERROR);

    private static final Judge.Verdict UNCHECKED =
            new Judge.Verdict(Judge.Action.ALLOW, null, List.of(), List.of());

    private Check() {
    }

    static Judge.Verdict run(Settings settings, ClientConnection connection, EventBuilder event,
            AuthenticationSessionModel session) {
        Map<String, String> details = new HashMap<>();
        Judge.Verdict verdict = UNCHECKED;
        try {
            // Keycloak's own view of the client: behind a reverse proxy, its proxy-headers and proxy-trusted-addresses
            // options make this the address the proxy forwarded, and without them it never passes the header on.
            Result result = Lookups.client(settings).lookup(connection.getRemoteAddr());
            verdict = Judge.judge(result, settings);
            verdict.unanswered().forEach(Notices::unanswered);
            describe(result, verdict, details);
        } catch (InternetDataException e) {
            details.put(ERROR, e.kind().name().toLowerCase(Locale.ROOT));
            Notices.failed(e.kind(), details.get(ERROR));
        } catch (RuntimeException e) {
            details.put(ERROR, "unexpected");
            Notices.failed(ErrorKind.SERVER_ERROR, e.toString());
        }
        for (String name : DETAILS) {
            session.removeAuthNote(name);
        }
        details.forEach(session::setAuthNote);
        details.forEach(event::detail);
        return verdict;
    }

    /** Puts a check's details on the event of a later request, since each request of a login has one of its own. */
    static void recall(EventBuilder event, AuthenticationSessionModel session) {
        for (String name : DETAILS) {
            String value = session.getAuthNote(name);
            if (value != null) {
                event.detail(name, value);
            }
        }
    }

    private static void describe(Result result, Judge.Verdict verdict, Map<String, String> details) {
        details.put(ACTION, verdict.action().name().toLowerCase(Locale.ROOT));
        details.put(MATCHED, verdict.matchedKeys());
        String country = result.location().getCountry();
        if (country != null && !country.isEmpty()) {
            details.put(COUNTRY, country);
        }
        Long asn = result.asn().getAsn();
        if (asn != null && asn != 0) {
            details.put(NETWORK, "AS" + asn + " " + result.asn().getName());
        }
        result.company().map(company -> company.getName()).filter(name -> !name.isEmpty())
                .ifPresent(name -> details.put(COMPANY, name));
    }
}
