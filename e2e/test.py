"""Logs in and signs up through a Keycloak whose flows run the checks, from addresses the API has answered for.

Keycloak runs with --proxy-headers xforwarded, so each request's X-Forwarded-For is the address the checks see.
"""
import hashlib
import hmac
import html
import json
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar, DefaultCookiePolicy

KC = os.environ["KC"]
CLEAN, BRITISH, COMCAST = "24.48.0.1", "81.2.69.142", "73.15.1.2"
VPN, TOR = "185.65.134.1", "171.25.193.25"
OTP_SECRET = b"internetdata-e2e-otp"
# Whether the realm has Keycloak's own 2FA sub-flow too.
OWN_2FA = os.environ["OWN_2FA"] == "y"
failed = []


def main():
    answer = Browser(CLEAN).login("alice")
    expect("a clean login passes", answer.code_issued)
    event = last_event("LOGIN")
    expect("and its event says where it came from", event.get("internetdata_country") == "CA", event)

    for name, address, message in (
        ("a login from a blocked country", BRITISH, "Access from your country isn't allowed here."),
        ("a login from a blocked network", COMCAST, "Access from your network isn't allowed here."),
        ("a Tor login", TOR, "Access through Tor isn't allowed here. Try again without it."),
    ):
        answer = Browser(address).login("alice")
        expect(f"{name} is denied, saying why", answer.status == 403 and answer.said == message, answer)
    event = last_event("LOGIN_ERROR")
    expect("a denied login is an event", event.get("error") == "access_denied", event)
    expect("which says what matched", "tor" in event.get("internetdata_matched", ""), event)

    for _ in range(4):
        Browser(TOR).login("alice")
    expect("a denial isn't a failed password", Browser(CLEAN).login("alice").code_issued)

    expect("a VPN login has to set up OTP", Browser(VPN).login("alice").location_has("CONFIGURE_TOTP"))
    browser = Browser(VPN)
    page = browser.login("bob")
    expect("or give it", 'id="kc-otp-login-form"' in page.body, page)
    expect("once, and then passes", browser.submit(page, otp=totp()).code_issued)
    event = last_event("LOGIN")
    expect("its event still says why", event.get("internetdata_matched") == "vpn,hosting", event)
    if OWN_2FA:
        page = Browser(CLEAN).login("bob")
        expect("a clean login with a code set up is asked by Keycloak itself", 'id="kc-otp-login-form"' in page.body, page)

    expect("a clean direct grant gets its token", "access_token" in Browser(CLEAN).direct_grant("alice"))
    answer = Browser(TOR).direct_grant("alice")
    expect("one through Tor gets an OAuth error", answer.get("error") == "invalid_grant", answer)

    browser = Browser(CLEAN)
    expect("a clean sign-up passes", browser.sign_up("carol").code_issued)
    event = last_event("REGISTER")
    expect("and its event says where it came from", event.get("internetdata_country") == "CA", event)
    answer = Browser(BRITISH).sign_up("dave")
    expect("a sign-up from a blocked country is refused", answer.said == "Access from your country isn't allowed here.", answer)
    browser = Browser(CLEAN)
    page = browser.open_sign_up()
    browser.address = TOR
    answer = browser.sign_up("dave", page)
    expect("so is one opened from a clean address and sent through Tor", answer.said.startswith("Access through Tor"), answer)
    expect("neither made a user", not admin("GET", "/users?username=dave&exact=true"))
    answer = Browser(TOR).sign_up("carol")
    expect("one with a taken name is told of the denial alone", answer.said.startswith("Access through Tor"), answer)
    event = last_event("REGISTER_ERROR")
    expect("and its event says so, whatever its error", event.get("internetdata_action") == "deny", event)
    expect("a sign-up through a VPN has to set up OTP", Browser(VPN).sign_up("erin").location_has("CONFIGURE_TOTP"))

    check_in_front_of("checked registration")
    expect("a check in front of the sign-up form denies it", Browser(TOR).open_sign_up().status == 403)
    expect("and posting to the check gets no one past it", not posts_past_the_check(Browser(TOR)))
    sys.exit(1 if failed else 0)


def expect(what, holds, got=None):
    print(f"ok   {what}" if holds else f"FAIL {what}: {got}")
    if not holds:
        failed.append(what)


class Answer:
    def __init__(self, status, location, body):
        self.status, self.location, self.body = status, location or "", body
        said = re.search(r"Access [^<]*allowed here[^<]*", body)
        self.said = html.unescape(said.group(0)).strip() if said else ""
        self.code_issued = self.location.startswith("http://localhost/cb?") and "code=" in self.location

    def location_has(self, text):
        return text in self.location or text in self.body

    def __repr__(self):
        return f"{self.status} {self.location[:120]} {self.said}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Browser:
    def __init__(self, address):
        self.address = address
        # Keycloak marks its cookies Secure on plain HTTP too, which a browser on localhost lets by.
        jar = CookieJar(policy=DefaultCookiePolicy(secure_protocols=("http", "https")))
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)

    def request(self, url, form=None):
        data = None if form is None else urllib.parse.urlencode(form).encode()
        request = urllib.request.Request(url, data=data, headers={"X-Forwarded-For": self.address})
        try:
            response = self.opener.open(request)
        except urllib.error.HTTPError as error:
            response = error
        return Answer(response.status, response.headers.get("Location"), response.read().decode())

    def open(self, page):
        query = "client_id=test-client&response_type=code&scope=openid&redirect_uri=http://localhost/cb"
        return self.request(f"{KC}/realms/test/protocol/openid-connect/{page}?{query}")

    def submit(self, page, **form):
        return self.request(html.unescape(re.search(r'<form[^>]*action="([^"]*)"', page.body).group(1)), form)

    def login(self, user):
        return self.submit(self.open("auth"), username=user, password=f"{user}-test-password")

    def direct_grant(self, user):
        form = {"grant_type": "password", "client_id": "test-client", "username": user, "password": f"{user}-test-password"}
        return json.loads(self.request(f"{KC}/realms/test/protocol/openid-connect/token", form).body)

    def open_sign_up(self):
        return self.open("registrations")

    def sign_up(self, user, page=None):
        password = f"{user}-test-password"
        return self.submit(page or self.open_sign_up(), **{
            "username": user, "email": f"{user}@example.test", "firstName": user, "lastName": "Test",
            "password": password, "password-confirm": password,
        })


def posts_past_the_check(browser):
    """What a denied user can try: a post to the check itself, with the session code of the login page they can open
    and the check's ID, which Keycloak's own page-expired page links."""
    login = html.unescape(re.search(r'action="([^"]*authenticate[^"]*)"', browser.open("auth").body).group(1))
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(login).query))
    sign_up = f"{KC}/realms/test/login-actions/registration?"
    browser.request(sign_up + urllib.parse.urlencode({k: query[k] for k in ("client_id", "tab_id")}))
    stale = {k: v for k, v in query.items() if k != "session_code"} | {"execution": "0" * 8}
    expired = html.unescape(browser.request(sign_up + urllib.parse.urlencode(stale)).body)
    check = re.search(r"execution=([0-9a-f-]{36})", expired).group(1)
    answer = browser.request(sign_up + urllib.parse.urlencode(query | {"execution": check}), form={})
    if answer.location.startswith(KC):
        answer = browser.request(answer.location)
    return "kc-register-form" in answer.body


def check_in_front_of(flow):
    path = f"/authentication/flows/{urllib.parse.quote(flow)}/executions"
    admin("POST", f"{path}/execution", {"provider": "internetdata-check"})
    step = next(e for e in admin("GET", path) if e.get("providerId") == "internetdata-check")
    admin("PUT", path, step | {"requirement": "REQUIRED"})
    admin("POST", f"/authentication/executions/{step['id']}/config", {"alias": "front rules", "config": {"cache_minutes": "0"}})
    admin("POST", f"/authentication/executions/{step['id']}/raise-priority", {})


def last_event(kind):
    event = admin("GET", f"/events?type={kind}&max=1")[0]
    return event.get("details", {}) | {"error": event.get("error")}


def admin(method, path, body=None):
    form = {"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": os.environ["ADMIN"]}
    token = call("POST", "/realms/master/protocol/openid-connect/token", urllib.parse.urlencode(form).encode())
    data = None if body is None else json.dumps(body).encode()
    return call(method, f"/admin/realms/test{path}", data, {
        "Authorization": f"Bearer {token['access_token']}", "Content-Type": "application/json",
    })


def call(method, path, data=None, headers=None):
    with urllib.request.urlopen(urllib.request.Request(KC + path, data, headers or {}, method=method)) as response:
        body = response.read()
        return json.loads(body) if body else None


def totp():
    digest = hmac.new(OTP_SECRET, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06}"


main()
