package io.internetdata.keycloak;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.keycloak.OAuthErrorException;
import org.keycloak.authentication.AuthenticationFlowCallback;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;

/** The step in a login flow: denies the login, marks it for OTP, or lets it through, as {@link Check} judges it. */
final class InternetDataAuthenticator implements AuthenticationFlowCallback {
    static final String OTP_NOTE = "internetdata.otp";

    // Where Keycloak runs the direct grant flow, in which a program asks for a token and no one sees a page.
    private static final String DIRECT_GRANT_PATH = "token";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        Settings settings = Settings.from(context.getAuthenticatorConfig());
        Judge.Verdict verdict = Check.run(settings, context.getConnection(), context.getEvent(),
                context.getAuthenticationSession());
        context.getAuthenticationSession().removeAuthNote(OTP_NOTE);
        switch (verdict.action()) {
            case DENY -> {
                // Keycloak records nothing for a challenge, so a denial becomes an event here or nowhere.
                context.getEvent().error(Errors.ACCESS_DENIED);
                // Never failureChallenge: before 26.6, Keycloak's brute force detection takes that for a wrong
                // password, and locks out a user whose password was right.
                context.forceChallenge(denial(context, settings.denial(verdict.because())));
            }
            case OTP -> {
                context.getAuthenticationSession().setAuthNote(OTP_NOTE, "true");
                context.success();
            }
            default -> context.success();
        }
    }

    private static Response denial(AuthenticationFlowContext context, String message) {
        if (DIRECT_GRANT_PATH.equals(context.getFlowPath())) {
            return Response.status(Response.Status.BAD_REQUEST).type(MediaType.APPLICATION_JSON_TYPE)
                    .entity(new OAuth2ErrorRepresentation(OAuthErrorException.INVALID_GRANT, message)).build();
        }
        return context.form().setError(message).createErrorPage(Response.Status.FORBIDDEN);
    }

    /** A request posted back to this step, which has no form of its own: only a denied user can send one. */
    @Override
    public void action(AuthenticationFlowContext context) {
        authenticate(context);
    }

    /** The login may end some requests after this step, once the user has given their OTP. */
    @Override
    public void onParentFlowSuccess(AuthenticationFlowContext context) {
        Check.recall(context.getEvent(), context.getAuthenticationSession());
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
