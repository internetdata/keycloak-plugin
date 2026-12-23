package io.internetdata.keycloak;

import java.util.Locale;

import jakarta.ws.rs.core.Response;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import io.internetdata.ErrorKind;
import io.internetdata.InternetDataException;
import io.internetdata.Result;

/**
 * Looks up the address a login or a sign-up comes from and denies it, marks it for OTP, or lets it through, by the
 * action the realm set for each rule it matches. What the lookup said and what came of it go on the login event as
 * details. Any failure of the lookup lets the user through: a lookup never locks anyone out.
 */
final class InternetDataAuthenticator implements Authenticator {
    static final String OTP_NOTE = "internetdata.otp";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        Settings settings = Settings.from(context.getAuthenticatorConfig());
        // Keycloak's own view of the client: behind a reverse proxy, its proxy-headers and proxy-trusted-addresses
        // options make this the address the proxy forwarded, and without them it never passes the header on.
        String address = context.getConnection().getRemoteAddr();

        Result result;
        Judge.Verdict verdict;
        try {
            result = Lookups.client(settings).lookup(address);
            verdict = Judge.judge(result, settings);
        } catch (InternetDataException e) {
            String kind = e.kind().name().toLowerCase(Locale.ROOT);
            Notices.failed(e.kind(), kind);
            context.getEvent().detail("internetdata_error", kind);
            context.success();
            return;
        } catch (RuntimeException e) {
            Notices.failed(ErrorKind.SERVER_ERROR, e.getClass().getSimpleName());
            context.success();
            return;
        }

        verdict.unanswered().forEach(Notices::unanswered);
        describe(context.getEvent(), result, verdict);
        switch (verdict.action()) {
            case DENY -> {
                // Keycloak records nothing for a challenge, so a denial becomes an event here or nowhere.
                context.getEvent().error(Errors.ACCESS_DENIED);
                Response page = context.form().setError(settings.denial(verdict.because()))
                        .createErrorPage(Response.Status.FORBIDDEN);
                context.failureChallenge(AuthenticationFlowError.ACCESS_DENIED, page);
            }
            case OTP -> {
                context.getAuthenticationSession().setAuthNote(OTP_NOTE, "true");
                context.success();
            }
            default -> context.success();
        }
    }

    private static void describe(EventBuilder event, Result result, Judge.Verdict verdict) {
        event.detail("internetdata_action", verdict.action().name().toLowerCase(Locale.ROOT));
        event.detail("internetdata_matched", verdict.matchedKeys());
        String country = result.location().getCountry();
        if (country != null && !country.isEmpty()) {
            event.detail("internetdata_country", country);
        }
        Long asn = result.asn().getAsn();
        if (asn != null && asn != 0) {
            event.detail("internetdata_network", "AS" + asn + " " + result.asn().getName());
        }
        result.company().map(company -> company.getName()).filter(name -> !name.isEmpty())
                .ifPresent(name -> event.detail("internetdata_company", name));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        context.success();
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }
}
