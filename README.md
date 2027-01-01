# [<img src="https://s3.internetdata.io/internetdata-public/brand/mark.svg" alt="InternetData" height="28"/>](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=keycloak-plugin) InternetData for Keycloak

[![Maven Central](https://img.shields.io/maven-central/v/io.internetdata/internetdata-keycloak)](https://central.sonatype.com/artifact/io.internetdata/internetdata-keycloak)
[![license](https://img.shields.io/github/license/internetdata/keycloak-plugin)](LICENSE)

A [Keycloak](https://www.keycloak.org) authenticator that looks up the address each login and sign-up comes from with the [InternetData](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=keycloak-plugin) API. You choose what a country, a network, a company, or a VPN, a proxy or Tor does: let the user through, require OTP, or deny them with a message.

## Getting Started

Download `internetdata-keycloak-<version>.jar` from the [latest release](https://github.com/internetdata/keycloak-plugin/releases/latest) (it's also `io.internetdata:internetdata-keycloak` on Maven Central), copy it into Keycloak's `providers/` folder, and restart Keycloak (`bin/kc.sh build` first for an optimized server). Then, in the admin console:

1. Under **Authentication**, duplicate the **browser** flow. After **Username Password Form**, add the step **InternetData: Check the Address** as Required, and set its key and its rules.
2. To require OTP, add a Conditional sub-flow after it holding **InternetData: Rule Requires OTP** and **OTP Form**, both Required. So that nobody is asked for two codes, add **Condition - sub-flow executed** to the flow's own 2FA sub-flow, as Required, with your sub-flow's name and the result `not-executed` (from Keycloak 26.1). Then bind the flow as the browser flow.
3. For sign-ups, duplicate the **registration** flow, add the step of the same name at the end of its form, after **Registration User Profile Creation**, as Required, and bind that flow too.

A login that never reaches the password form isn't checked there. For an identity provider, put the step in a flow of its own and make that the provider's post login flow. For password grants, add it to the direct grant flow.

Get a key at [app.internetdata.io/api/keys](https://app.internetdata.io/api/keys?utm_source=readme&utm_medium=referral&utm_campaign=keycloak-plugin): a free key, with no card, checks countries, networks, Tor and privacy relays. The other rules take [a paid plan](https://internetdata.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=keycloak-plugin), at the volume you need.

### Behind a reverse proxy

Two settings let the check see each user's address in place of your proxy's:

- Start Keycloak with `--proxy-headers xforwarded`, and `--proxy-trusted-addresses` set to your proxies.
- Have the proxy **replace** `X-Forwarded-For` with the address that connected to it. In nginx that's `proxy_set_header X-Forwarded-For $remote_addr;`. Keycloak takes the first address in the header, so with a proxy that adds to it, as `$proxy_add_x_forwarded_for` does, a user on Tor can write a clean address there and be judged by that one.

## Settings

| Setting | What it does |
|---|---|
| API key | Your InternetData key. |
| Countries | Two-letter codes, such as `CU, IR, KP`. **Use the countries as** says whether they're the ones that match (`block`) or the only ones that don't (`allow`). |
| Networks | AS numbers, such as `AS9009, AS212238`. |
| Companies | Each company by its domain or its whole name, such as `example.com`. |
| When the country matches, the network is listed, the company is listed | `allow`, `otp` or `deny` for each, `deny` unless you change it. |
| Through a VPN, a proxy, Tor, a privacy relay, a hosting network, a mail server | The same three for each. Tor is denied and the rest let through unless you change it. A proxy is a residential, mobile, datacenter, ISP or public one. |
| Denial message | What a denied user sees, `{signal}` naming why. |
| Cache minutes | How long an address's answer is reused on each node, 60 by default; 0 looks up every time. |

For a login, `otp` needs the conditional sub-flow above. For a sign-up, it has the new user set up OTP.

OTP protects an account that already has it. A user without it is asked to set it up during that same login, so somebody with a stolen password sets up their own phone. Have your users enroll first, or choose `deny`.

## How it decides

- When an address matches several rules, the strongest action wins: deny, then OTP, then allow.
- When the API doesn't answer within 3 seconds, or answers with an error, the user goes through: a lookup never locks anyone out. Keycloak's log says so, as an error once your quota is spent.
- A rule that reads something your key isn't answered matches no one, and the log names it once. A country that isn't known matches neither kind of list, and a private or reserved address matches nothing. An entry that can't be read is logged and never denies anyone.
- A privacy relay, such as iCloud Private Relay, never matches the hosting or proxy rule, though it often runs on a hosting network and some of its addresses are in proxy pools. Its own rule decides, and a VPN, a country, a network or a company you listed still counts. A bot whose operator vouches for its address, such as Googlebot, goes through.
- Each login or sign-up event carries what the check found: `internetdata_action`, `internetdata_matched` (such as `vpn,hosting`), `internetdata_country`, `internetdata_network` and `internetdata_company`. Only the event of a login that has to set up OTP first lacks them.
- A denied login is an `access_denied` event. So is a denied sign-up, unless another part of its form was wrong too, and `internetdata_action` is `deny` either way.

## What it sends

For each login or sign-up, the address it came from, with your key, to https://api.internetdata.io, naming `internetdata-keycloak/<version>` in the User-Agent. Nothing about the user leaves Keycloak. Our privacy policy is at [internetdata.io/privacy](https://internetdata.io/privacy?utm_source=readme&utm_medium=referral&utm_campaign=keycloak-plugin), and questions go to support@internetdata.io.

## Development

`mvn package` builds the jar and runs the unit tests against a stand-in for the API, which gives the answers it served for each address in `e2e/answers.json`. `scripts/e2e.sh [<keycloak version>]` installs the jar in Keycloak's own image, then logs in and signs up through it, and passes on Keycloak 26.0 to 26.8. Both run in Docker or with Maven and Java 17 or later.

## Other Libraries

There are official InternetData client libraries available for many languages including PHP, Python, Go, Java, and Ruby. See our GitHub at https://github.com/internetdata for more.

## About InternetData

Geolocation, anonymity, ownership, network, service and domain data for any IP address, AS or domain, by API or as databases you download.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.internetdata.io/internetdata-public/brand/logo-dark.svg"><img src="https://s3.internetdata.io/internetdata-public/brand/logo.svg" alt="InternetData" height="40"/></picture>](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=keycloak-plugin)

## License

This project is licensed under the [MIT License](LICENSE).
