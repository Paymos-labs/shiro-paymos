# Changelog

All notable changes to `io.paymos:shiro-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Apache Shiro 2.x (Jakarta EE) integration with zero third-party runtime dependencies (`org.apache.shiro:shiro-web:2.0.2`, `org.apache.shiro:shiro-core:2.0.2`, and `jakarta.servlet:jakarta.servlet-api:6.0.0` declared `provided`).
- `PaymosWebhookAuthenticationToken` implementing `HostAuthenticationToken` with redacted `getPrincipal()`, `getCredentials()`, and `toString()`.
- `PaymosWebhookPrincipal` immutable `Serializable` principal exposing verified webhook identity, environment (`live`/`sandbox`), amounts, network, signed `chain_id`, and Shiro roles/wildcard permissions.
- `PaymosWebhookRealm` extending `AuthorizingRealm` with dual-secret rotation, zero-oracle constant-work dummy HMAC, internal HMAC-SHA256 verification proof `CredentialsMatcher`, optional `PaymosEventReplayStore` (`InMemoryPaymosEventReplayStore`, bounded FIFO/TTL) keyed by `<live|test>:<event_id>`, and least-privilege Shiro role/permission mapping (`paymos:webhook`, `paymos:env:live`/`paymos:env:sandbox`, `paymos:event:*`, `paymos:env:<env>:*`).
- `PaymosWebhookAuthenticatingFilter` extending `AuthenticatingFilter` with stateless no-session enforcement, strict `POST`-only and `application/json` checks, forbidden header alias & duplicate `X-Webhook-Signature` rejection, bounded streaming `CachedBodyHttpServletRequest` (`<= 1 MiB`, `413` before buffering), replay-lease rollback on downstream errors/`5xx`, and scrubbed RFC 9457 `application/problem+json` responses.
- `PaymosMerchantSigner` and `PaymosSigner` for signing outgoing Paymos Merchant API v1 requests (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`), RFC 3986 encode-before-sort query canonicalization, origin locking (`https://api.paymos.io` + explicit loopback opt-in), and route-to-key role enforcement.
- Zero-dependency `PaymosJson` (strict RFC 8259, `depth <= 32`), `PaymosCatalog`, `PaymosCheckoutUrl`, `PaymosProblemDetails`, and single-pass O(N) `PaymosRedactor` with RFC 9110 §11.2 BWS handling and zero false positives on `WWW-Authenticate`.
