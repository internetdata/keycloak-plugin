package io.internetdata.keycloak;

import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;

import io.internetdata.InternetData;

/**
 * One SDK client per key and cache lifetime, shared by every login on this Keycloak node, so the SDK's cache keeps
 * a repeat address from costing another lookup. A lookup gets 3 seconds and no retry: a login waits on it.
 */
final class Lookups {
    static final String API_URL_PROPERTY = "internetdata.api.url";
    static final String VERSION = version();

    private static final ConcurrentHashMap<String, InternetData> CLIENTS = new ConcurrentHashMap<>();

    private Lookups() {
    }

    static InternetData client(Settings settings) {
        String id = settings.apiKey() + " " + settings.cacheTtl();
        return CLIENTS.computeIfAbsent(id, ignored -> build(settings));
    }

    private static InternetData build(Settings settings) {
        InternetData.Builder builder = InternetData.builder()
                .httpClient(new UserAgentHttpClient("internetdata-keycloak/" + VERSION + " (Java "
                        + Runtime.version().feature() + ")"))
                .requestTimeout(Duration.ofSeconds(3))
                .retries(0);
        if (settings.apiKey() != null) {
            builder.apiKey(settings.apiKey());
        }
        if (settings.cacheTtl().isZero()) {
            builder.cacheEnabled(false);
        } else {
            builder.cacheTtl(settings.cacheTtl());
        }
        String base = System.getProperty(API_URL_PROPERTY);
        if (base != null && !base.isBlank()) {
            builder.baseUrl(base);
        }
        return builder.build();
    }

    private static String version() {
        try (InputStream in = Lookups.class.getResourceAsStream("/internetdata-keycloak.properties")) {
            Properties properties = new Properties();
            if (in != null) {
                properties.load(in);
            }
            return properties.getProperty("version", "dev");
        } catch (IOException e) {
            return "dev";
        }
    }
}
