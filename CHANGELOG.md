# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.1.0 - 2027-01-01

### Features

- Count an ISP proxy as a proxy. It's a proxy server in a datacenter, on addresses an internet provider registers or announces ([`bb9ca2d`](https://github.com/internetdata/keycloak-plugin/commit/bb9ca2d254b58c114bdef299c6b597465ed44521))

### Fixes

- Judge a privacy relay, such as iCloud Private Relay, by its own rule and no longer as a proxy too. Denying proxies denied some iPhone users. A VPN, a country, a network or a company you listed still counts ([`bb9ca2d`](https://github.com/internetdata/keycloak-plugin/commit/bb9ca2d254b58c114bdef299c6b597465ed44521))
- README: have your reverse proxy replace `X-Forwarded-For`, or a user on Tor can write a clean address there. Ask for one code and not two, and enroll people before you ask for OTP ([`e38770b`](https://github.com/internetdata/keycloak-plugin/commit/e38770bb6887af140847fcd32440a5054eeb36c5))

## 1.0.0 - 2026-12-23

### Features

- Deny logins and sign-ups, or require OTP, by country, network, company, VPN, proxy or Tor ([`5252ec3`](https://github.com/internetdata/keycloak-plugin/commit/5252ec3bf4ab125889d41a13aad0d7cb0187b12e))
