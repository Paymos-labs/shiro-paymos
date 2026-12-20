# Paymos Integration for Apache Shiro (`shiro-paymos`)

Official MIT-licensed Java 17/21 **Apache Shiro 2.x integration extension** (`io.paymos:shiro-paymos`) for authenticating, authorizing, and deduplicating [Paymos](https://paymos.io/) custodial crypto payment webhooks and signing outgoing Paymos Merchant API v1 requests.

`org.apache.shiro:shiro-web:2.0.2` (`jakarta`), `org.apache.shiro:shiro-core:2.0.2` (`jakarta`), and `jakarta.servlet:jakarta.servlet-api:6.0.0` are declared `<scope>provided</scope>`, and the library ships with **zero third-party runtime dependencies** — no Jackson, Netty, Guava, or Apache Commons version conflicts in your Servlet, Spring Boot 3+, or Jakarta EE runtime.

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or KYB gating Sandbox or Production at sign-up. It accepts **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places)** and **gold-backed `XAUT` (6 invoice decimal places)** across **13 mainnet deposit networks** and **11 withdrawal / Payment Channel networks** (`NEAR` and `SUI` are deposit-only), with invoicing in **45 ISO 4217 fiat currencies** (`0`/`2`/`3` minor-unit decimal places) or supported crypto assets, a **1.0%** standard incoming processing fee (down to **0.3%** on request for high-volume merchants), and **0%** Paymos withdrawal commission (disclosed subsidised network fee only).

---

## Maven Installation

Add `io.paymos:shiro-paymos` alongside Apache Shiro 2.x (`jakarta` classifier) and Jakarta Servlet 6.0+:

```xml
<dependency>
    <groupId>io.paymos</groupId>
    <artifactId>shiro-paymos</artifactId>
    <version>1.0.0</version>
</dependency>
```

---

## Apache Shiro Components

1. **`PaymosWebhookAuthenticatingFilter`** (`AuthenticatingFilter`):
   - Stateless Jakarta Servlet filter that forces `DefaultSubjectContext.SESSION_CREATION_ENABLED = Boolean.FALSE` (never creates an HTTP session) and returns `false` from `isAccessAllowed` so every webhook delivery is cryptographically verified fresh.
   - Enforces strict HTTP `POST` (rejecting `X-HTTP-Method-Override` with `405 Method Not Allowed` + `Allow: POST`), strict `application/json` `Content-Type` (`415 Unsupported Media Type`), non-identity `Content-Encoding` rejection (`415`), and pre-body header validation rejecting forbidden signature header aliases and duplicate `X-Webhook-Signature` headers (`400 Bad Request`).
   - Wraps the request with **`CachedBodyHttpServletRequest`**, pre-checking `Content-Length` and streaming incrementally up to `maxBodyBytes` (default `1 MiB`) so oversized bodies fail fast with `413 Payload Too Large` before unbounded buffering, while downstream controllers can still re-read `request.getInputStream()` and `request.getReader()`.
   - Attaches the verified `PaymosWebhookPrincipal` to request attribute `io.paymos.shiro.WEBHOOK_PRINCIPAL`, rolls back replay-store leases if downstream handling throws or emits HTTP `5xx`, and returns scrubbed **RFC 9457 `application/problem+json`** with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` on all rejections.
2. **`PaymosWebhookRealm`** (`AuthorizingRealm`):
   - Authenticates `PaymosWebhookAuthenticationToken` using constant-time `MessageDigest.isEqual` across every `(secret, v1)` pair for `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) with dual-secret rotation (`primarySecretSupplier` + optional `previousSecretSupplier`), bounded replay tolerance (`0..86400s`), zero secret-presence oracle (constant-work dummy HMAC on missing/invalid secrets), and an internal realm-bound HMAC-SHA256 verification proof `CredentialsMatcher` (never storing raw secrets in `AuthenticationInfo` or using plaintext equality).
   - Parses strict RFC 8259 JSON (`depth <= 32`) and enforces Paymos domain invariants: all 18 canonical webhook events, all 9 wire invoice statuses, `invoice.paid_late` preserving terminal `expired`/`underpaid` + `paid_late_at > 0`, 13 deposit vs. 11 withdrawal/Payment Channel networks (rejecting deposit-only `NEAR`/`SUI` and chain IDs `-15`/`-21`), signed negative non-EVM `chain_id` values (`-239`/`-3`/`-2`/`-15`/`-21`), numeric `applied_fee_percent`/`customer_fee_percent` (`0..100`), canonical string-only financial amounts (up to 18 decimal places), and Hosted Checkout URL allowlisting (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) bound to `invoice_id`.
   - Supports pluggable **`PaymosEventReplayStore`** (including thread-safe bounded FIFO/TTL **`InMemoryPaymosEventReplayStore`**) keyed by environment-isolated `<live|test>:<event_id>`.
   - Maps verified deliveries into least-privilege Shiro roles and wildcard permissions:
     - **Roles:** `paymos:webhook`, `paymos:env:live` or `paymos:env:sandbox`
     - **Permissions:** `paymos:event:<colon_event>` (e.g., `paymos:event:invoice:paid`, `paymos:event:payment_channel:deposit:confirmed`), `paymos:env:<live|sandbox>:<colon_event>` (e.g., `paymos:env:live:invoice:paid`), and `paymos:category:<invoice|withdrawal|payment_channel>`
3. **`PaymosMerchantSigner`** & **`PaymosSigner`**:
   - Signs outgoing Merchant API v1 requests to `https://api.paymos.io` with `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp`, RFC 3986 encode-before-sort query canonicalization, route-to-key role guards (`pk_*` vs. `rk_*`), and explicit loopback opt-in for local mock tests.

---

## Quickstart: `shiro.ini` Configuration

> **Note on secret interpolation:** Apache Shiro's default `DefaultInterpolator` does not expand `${...}` environment variables unless Apache Commons Configuration (`CommonsInterpolator`, using `${env:PAYMOS_WEBHOOK_SECRET}`) is configured. For zero-dependency runtime secret injection or dual-secret rotation, prefer wiring `PaymosWebhookRealm` programmatically with `PaymosSecretSupplier` (see below).

```ini
[main]
replayStore = io.paymos.shiro.InMemoryPaymosEventReplayStore

paymosRealm = io.paymos.shiro.PaymosWebhookRealm
paymosRealm.webhookSecret = ${env:PAYMOS_WEBHOOK_SECRET}
paymosRealm.toleranceSeconds = 300
paymosRealm.expectedEnvironment = live
paymosRealm.replayStore = $replayStore
paymosRealm.rejectDuplicates = true

securityManager.realms = $paymosRealm

paymosWebhook = io.paymos.shiro.PaymosWebhookAuthenticatingFilter
paymosWebhook.maxBodyBytes = 1048576
paymosWebhook.strictJsonContentType = true

[urls]
/webhooks/paymos = noSessionCreation, paymosWebhook
```

---

## Quickstart: Spring Boot 3 / Jakarta EE Usage with `@RequiresPermissions`

```java
import io.paymos.shiro.InMemoryPaymosEventReplayStore;
import io.paymos.shiro.PaymosWebhookAuthenticatingFilter;
import io.paymos.shiro.PaymosWebhookPrincipal;
import io.paymos.shiro.PaymosWebhookRealm;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.authz.annotation.RequiresPermissions;
import org.apache.shiro.authz.annotation.RequiresRoles;
import org.apache.shiro.subject.Subject;

// 1. Register PaymosWebhookRealm with secret suppliers for zero-downtime secret rotation
PaymosWebhookRealm realm = new PaymosWebhookRealm(
        () -> System.getenv("PAYMOS_WEBHOOK_SECRET"),
        () -> System.getenv("PAYMOS_PREVIOUS_WEBHOOK_SECRET")
);
realm.setToleranceSeconds(300L);
realm.setExpectedEnvironment("live");
realm.setReplayStore(new InMemoryPaymosEventReplayStore());

// 2. Enforce Shiro roles & wildcard permissions in your controller / service layer
@RequiresRoles("paymos:env:live")
@RequiresPermissions("paymos:event:invoice:paid")
public void handlePaidInvoice(HttpServletRequest request) throws Exception {
    Subject subject = SecurityUtils.getSubject();
    PaymosWebhookPrincipal principal =
            subject.getPrincipals().oneByType(PaymosWebhookPrincipal.class);

    // Downstream body remains replayable via CachedBodyHttpServletRequest
    String rawJson = new String(request.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    // Fulfill order using principal.invoiceId(), principal.amount(), principal.currency()...
}
```

---

## Signing Outgoing Paymos Merchant API Requests

```java
import io.paymos.shiro.PaymosMerchantSigner;
import java.net.http.HttpRequest;
import java.time.Instant;
import java.util.Map;

PaymosMerchantSigner signer = PaymosMerchantSigner.create(
        System.getenv("PAYMOS_API_KEY"),
        () -> System.getenv("PAYMOS_API_SECRET")
);

HttpRequest.Builder req = HttpRequest.newBuilder().GET();
signer.applyToHttpRequestBuilder(
        req,
        "GET",
        "/v1/invoices",
        Map.of("status", "paid", "limit", 50),
        null,
        Instant.now().getEpochSecond()
);
HttpRequest signedHttpRequest = req.build();
```

---

## Build & Verify

Requires **JDK 17+** (verified on Eclipse Temurin JDK 17 and JDK 21) and **Apache Maven 3.9+**:

```bash
mvn --batch-mode --no-transfer-progress clean verify
```

---

## Documentation Links

- [Paymos Homepage](https://paymos.io/)
- [API Overview](https://paymos.io/docs/overview)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## License

MIT License — see [LICENSE](LICENSE).
