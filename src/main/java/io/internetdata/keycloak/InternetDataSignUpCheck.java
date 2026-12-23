package io.internetdata.keycloak;

import java.util.List;

import jakarta.ws.rs.core.MultivaluedMap;

import org.keycloak.Config;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormActionFactory;
import org.keycloak.authentication.FormContext;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.events.Errors;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * The step in a sign-up form, which judges the address the form is sent from, as Keycloak's own reCAPTCHA step does its
 * token. A step in front of the form would judge the address it's opened from, and Keycloak doesn't ask it again.
 */
public final class InternetDataSignUpCheck implements FormAction, FormActionFactory {
    public static final String ID = "internetdata-signup-check";

    // Its own, never the login step's: Keycloak keeps notes when someone goes from the sign-up form to the login in the
    // same tab, and a step in front of the form keeps its verdict in the other.
    private static final String OTP_NOTE = "internetdata.signup-otp";

    private static final AuthenticationExecutionModel.Requirement[] CHOICES = {
        AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED,
    };
    private static final SettingsForm FORM =
            new SettingsForm("a sign-up", "has the new user set up OTP before they go on");

    @Override
    public void validate(ValidationContext context) {
        Settings settings = Settings.from(context.getAuthenticatorConfig());
        Judge.Verdict verdict = Check.run(settings, context.getConnection(), context.getEvent(),
                context.getAuthenticationSession());
        context.getAuthenticationSession().removeAuthNote(OTP_NOTE);
        if (verdict.action() == Judge.Action.DENY) {
            MultivaluedMap<String, String> sent = context.getHttpRequest().getDecodedFormParameters();
            context.error(Errors.ACCESS_DENIED);
            context.excludeOtherErrors();
            context.validationError(sent, List.of(new FormMessage(null, settings.denial(verdict.because()))));
            return;
        }
        if (verdict.action() == Judge.Action.OTP) {
            context.getAuthenticationSession().setAuthNote(OTP_NOTE, "true");
        }
        context.success();
    }

    @Override
    public void success(FormContext context) {
        if (!"true".equals(context.getAuthenticationSession().getAuthNote(OTP_NOTE))) {
            return;
        }
        // Put before the step that makes the user, this one has no user to keep the action, only the session.
        if (context.getUser() != null) {
            context.getUser().addRequiredAction(UserModel.RequiredAction.CONFIGURE_TOTP);
        } else {
            Notices.beforeTheUser();
            context.getAuthenticationSession().addRequiredAction(UserModel.RequiredAction.CONFIGURE_TOTP);
        }
    }

    @Override
    public void buildPage(FormContext context, LoginFormsProvider form) {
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
        return "Looks up the address a sign-up is sent from with InternetData, and denies it, has the new user set up "
                + "OTP, or lets it through, by its country, its network, its company and what the address is. Put it at "
                + "the end of the form, after the step that creates the user.";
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
    public FormAction create(KeycloakSession session) {
        return this;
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
