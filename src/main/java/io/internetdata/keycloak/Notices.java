package io.internetdata.keycloak;

import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

import org.jboss.logging.Logger;

import io.internetdata.ErrorKind;

/** What an admin needs to know and every login would otherwise repeat: once a node, or for a failure once a minute. */
final class Notices {
    private static final Logger LOG = Logger.getLogger("io.internetdata.keycloak");
    private static final long MINUTE = Duration.ofMinutes(1).toNanos();

    private static final Set<String> SAID = ConcurrentHashMap.newKeySet();
    private static final Map<String, AtomicReference<Long>> FAILED = new ConcurrentHashMap<>();

    private Notices() {
    }

    static void unusable(String setting, String value, String wants, String outcome) {
        once("InternetData: the setting '" + setting + "' holds '" + value.trim() + "', which is not " + wants + ", "
                + outcome);
    }

    /** A rule the realm acts on that the key's answers can't decide: it matches no one until they can. */
    static void unanswered(Judge.Rule rule) {
        once("InternetData: the rule for " + (rule.isSignal() ? rule.label : "companies") + " never matches, since the "
                + "answers to this API key leave out what it reads. The plans that answer it: "
                + "https://internetdata.io/pricing");
    }

    static void beforeTheUser() {
        once("InternetData: the sign-up check runs before the step that creates the user, so a new user who leaves the "
                + "OTP set-up unfinished is never asked for it again. Move it to the end of the registration form");
    }

    /** A spent quota leaves every login unchecked until it resets, so it is an error and any other failure a warning. */
    static void failed(ErrorKind kind, String what) {
        AtomicReference<Long> last = FAILED.computeIfAbsent(what, ignored -> new AtomicReference<>());
        Long before = last.get();
        long now = System.nanoTime();
        if (before != null && now - before < MINUTE || !last.compareAndSet(before, now)) {
            return;
        }
        LOG.logf(kind == ErrorKind.QUOTA_EXCEEDED ? Logger.Level.ERROR : Logger.Level.WARN,
                "InternetData: a lookup failed (%s), so the user goes through unchecked", what);
    }

    private static void once(String line) {
        if (SAID.add(line)) {
            LOG.warn(line);
        }
    }
}
