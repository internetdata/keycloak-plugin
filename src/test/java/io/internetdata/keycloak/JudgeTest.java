package io.internetdata.keycloak;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.models.AuthenticatorConfigModel;

import io.internetdata.InternetData;

/** The SDK against a stand-in for InternetData's API, which gives the answers the API served for each address
 * (e2e/answers.json). Public addresses: the SDK answers a private or documentation one itself, as a bogon. */
class JudgeTest {
    private static final String CLEAN = "24.48.0.1";
    private static final String BRITISH = "81.2.69.142";
    private static final String COMCAST = "73.15.1.2";
    private static final String MULLVAD = "185.65.134.1";
    private static final String TOR = "171.25.193.25";
    private static final String RELAY = "172.225.0.1";
    private static final String GOOGLEBOT = "66.249.66.1";
    /** Answered as a free key is: no VPN, proxy, hosting, mail server or company in it. */
    private static final String FREE = "45.83.91.1";
    private static final String ISP_PROXY = "203.12.0.1";
    private static final String POOLED_RELAY = "172.225.0.2";

    private static final List<String> USER_AGENTS = new CopyOnWriteArrayList<>();
    private static ObjectNode answers;
    private static HttpServer server;
    private static InternetData client;

    @BeforeAll
    static void start() throws IOException {
        answers = (ObjectNode) new ObjectMapper().readTree(Files.readString(Path.of("e2e/answers.json")));
        ObjectNode ispProxy = ((ObjectNode) answers.get(CLEAN)).deepCopy();
        answers.set(ISP_PROXY, ispProxy.put("ip", ISP_PROXY).put("is_ispproxy", true));
        ObjectNode pooled = ((ObjectNode) answers.get(RELAY)).deepCopy();
        answers.set(POOLED_RELAY, pooled.put("ip", POOLED_RELAY).put("is_resproxy", true));
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            USER_AGENTS.add(exchange.getRequestHeaders().getFirst("User-Agent"));
            JsonNode answer = answers.get(exchange.getRequestURI().getPath().substring(1));
            byte[] body = String.valueOf(answer).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(answer == null ? 404 : 200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        System.setProperty(Lookups.API_URL_PROPERTY, "http://127.0.0.1:" + server.getAddress().getPort());
        client = Lookups.client(settings("cache_minutes", "0"));
    }

    @AfterAll
    static void stop() {
        server.stop(0);
        System.clearProperty(Lookups.API_URL_PROPERTY);
    }

    @Test
    void anAddressNoRuleMatchesGoesThrough() {
        Judge.Verdict verdict = judge(CLEAN, settings("countries", "GB", "asns", "AS7922", "proxy_action", "deny"));
        assertEquals(Judge.Action.ALLOW, verdict.action());
        assertEquals("", verdict.matchedKeys());
        assertEquals(List.of(), verdict.unanswered());
    }

    @Test
    void torAloneIsDeniedByDefault() {
        Judge.Verdict verdict = judge(TOR, settings());
        assertEquals(Judge.Action.DENY, verdict.action());
        assertEquals(Judge.Rule.TOR, verdict.because());
        assertEquals("proxy,tor", verdict.matchedKeys());
        assertEquals(Judge.Action.ALLOW, judge(MULLVAD, settings()).action());
        assertEquals("vpn,hosting", judge(MULLVAD, settings()).matchedKeys());
    }

    @Test
    void theStrongestActionWins() {
        Judge.Verdict verdict = judge(TOR, settings("tor_action", "allow", "proxy_action", "otp"));
        assertEquals(Judge.Action.OTP, verdict.action());
        assertEquals(Judge.Rule.PROXY, verdict.because());
        verdict = judge(TOR, settings("proxy_action", "otp", "countries", "se", "country_action", "otp"));
        assertEquals(Judge.Action.DENY, verdict.action());
        assertEquals(Judge.Rule.TOR, verdict.because());
    }

    @Test
    void aBlockedCountryIsDenied() {
        Judge.Verdict verdict = judge(BRITISH, settings("countries", "ie, gb"));
        assertEquals(Judge.Action.DENY, verdict.action());
        assertEquals(Judge.Rule.COUNTRY, verdict.because());
        assertEquals("country", verdict.matchedKeys());
    }

    @Test
    void anAllowListDeniesEveryOtherCountryAndNeitherListAnUnknownOne() {
        Settings onlyCanada = settings("countries", "CA", "countries_mode", "allow");
        assertEquals(Judge.Action.ALLOW, judge(CLEAN, onlyCanada).action());
        assertEquals(Judge.Rule.COUNTRY, judge(BRITISH, onlyCanada).because());
        assertEquals(false, onlyCanada.countries().refuse(""));
        assertEquals(false, settings("countries", "CA").countries().refuse(""));
    }

    @Test
    void aSlipInAnAllowListNeverTurnsACountryAway() {
        for (String countries : List.of("Canada", "CA, Britain")) {
            assertEquals(Judge.Action.ALLOW,
                    judge(BRITISH, settings("countries", countries, "countries_mode", "allow")).action(), countries);
        }
        Settings both = settings("countries", "CA, UK", "countries_mode", " Allow ");
        assertEquals(Judge.Action.ALLOW, judge(BRITISH, both).action());
        assertEquals(Judge.Rule.COUNTRY, judge(COMCAST, both).because());
        // An allow list read as a block list would refuse exactly the countries it lets in.
        assertEquals(Judge.Action.ALLOW,
                judge(CLEAN, settings("countries", "CA", "countries_mode", "allowlist")).action());
    }

    @Test
    void aNetworkIsMatchedByItsNumberWithOrWithoutAS() {
        for (String asns : List.of("AS7922", "9009, 7922", "as7922")) {
            Judge.Verdict verdict = judge(COMCAST, settings("asns", asns, "asn_action", "otp"));
            assertEquals(Judge.Action.OTP, verdict.action(), asns);
            assertEquals(Judge.Rule.ASN, verdict.because(), asns);
        }
        assertEquals(Judge.Action.ALLOW, judge(COMCAST, settings("asns", "AS79220, AS792, Comcast")).action());
    }

    @Test
    void aCompanyIsMatchedByItsDomainOrItsWholeName() {
        for (String companies : List.of("Comcast.com", "example.com##comcast cable communications, llc")) {
            Judge.Verdict verdict = judge(COMCAST, settings("companies", companies));
            assertEquals(Judge.Action.DENY, verdict.action(), companies);
            assertEquals(Judge.Rule.COMPANY, verdict.because(), companies);
        }
        assertEquals(Judge.Action.ALLOW, judge(COMCAST, settings("companies", "Comcast")).action());
    }

    @Test
    void aRelayIsNeverAlsoHostingNorAProxy() {
        for (String address : List.of(RELAY, POOLED_RELAY)) {
            Judge.Verdict verdict = judge(address, settings("hosting_action", "deny", "proxy_action", "deny"));
            assertEquals(Judge.Action.ALLOW, verdict.action());
            assertEquals("relay", verdict.matchedKeys());
        }
        assertEquals(Judge.Rule.RELAY, judge(RELAY, settings("relay_action", "otp")).because());
    }

    @Test
    void aBotItsOperatorVouchesForIsLetThrough() {
        Judge.Verdict verdict = judge(GOOGLEBOT, settings("hosting_action", "deny", "countries", "US"));
        assertEquals(Judge.Action.ALLOW, verdict.action());
        assertEquals("hosting,country", verdict.matchedKeys());
    }

    @Test
    void aFieldTheKeyIsNotAnsweredMatchesNothingAndIsNamed() {
        Judge.Verdict verdict = judge(FREE, settings("vpn_action", "deny", "hosting_action", "otp",
                "companies", "m247global.com", "countries", "NO", "asns", "AS1"));
        assertEquals(Judge.Action.ALLOW, verdict.action());
        assertEquals("", verdict.matchedKeys());
        assertEquals(List.of(Judge.Rule.VPN, Judge.Rule.HOSTING, Judge.Rule.COMPANY), verdict.unanswered());
        assertEquals(Judge.Rule.ASN, judge(FREE, settings("asns", "AS9009")).because());
    }

    @Test
    void aPrivateAddressMatchesNothing() {
        Judge.Verdict verdict = judge("10.0.0.7", settings("vpn_action", "deny", "countries", "CA",
                "countries_mode", "allow"));
        assertEquals(Judge.Action.ALLOW, verdict.action());
        assertEquals(List.of(), verdict.unanswered());
    }

    @Test
    void anIspProxyIsAProxy() {
        assertEquals(Judge.Rule.PROXY, judge(ISP_PROXY, settings("proxy_action", "deny")).because());
    }

    @Test
    void aDeniedUserReadsWhyOrTheRealmsOwnMessage() {
        assertEquals("Access through a VPN isn't allowed here. Try again without it.",
                settings().denial(Judge.Rule.VPN));
        assertEquals("Access from your country isn't allowed here.", settings().denial(Judge.Rule.COUNTRY));
        assertEquals("No sign-ins from your network.",
                settings("deny_message", "No sign-ins from {signal}.").denial(Judge.Rule.ASN));
    }

    @Test
    void aValueItCannotUseKeepsTheDefault() {
        Settings settings = settings("vpn_action", "refuse", "cache_minutes", "an hour", "asns", "M247", "countries", "Britain");
        assertEquals(Judge.Action.ALLOW, settings.actions().get(Judge.Rule.VPN));
        assertEquals(60, settings.cacheTtl().toMinutes());
        assertEquals(false, settings.actsOn(Judge.Rule.ASN));
        assertEquals(false, settings.actsOn(Judge.Rule.COUNTRY));
        assertEquals(365, settings("cache_minutes", "999999999999999999").cacheTtl().toDays());
    }

    @Test
    void theExtensionNamesItselfFirstInTheUserAgent() {
        client.lookup(CLEAN);
        assertTrue(USER_AGENTS.get(USER_AGENTS.size() - 1).startsWith("internetdata-keycloak/"),
                USER_AGENTS.get(USER_AGENTS.size() - 1));
    }

    private static Judge.Verdict judge(String address, Settings settings) {
        return Judge.judge(client.lookup(address), settings);
    }

    private static Settings settings(String... pairs) {
        Map<String, String> config = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            config.put(pairs[i], pairs[i + 1]);
        }
        AuthenticatorConfigModel model = new AuthenticatorConfigModel();
        model.setConfig(config);
        return Settings.from(model);
    }
}
