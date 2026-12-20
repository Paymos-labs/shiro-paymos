# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io**. Do not open public GitHub issues for undisclosed vulnerabilities.

Include as much detail as possible (affected class, reproduction steps, and expected vs. observed behavior). We acknowledge security reports promptly and coordinate disclosure once a fix is verified.

## Security Architecture Notes

- **Zero-oracle constant-time webhook verification:** `PaymosWebhookVerifier` enforces payload size cap (`<= 1 MiB`), replay tolerance (`0..86400s`), `X-Webhook-Signature` syntax (`t={unix},v1={64-lower-hex}[,v1=...]`), and timestamp skew before secret evaluation. Missing or invalid signing secrets execute a constant-work dummy HMAC-SHA256 using an internal non-prefixed timing pad and always fail closed with HTTP `401 Unauthorized` (zero secret-presence oracle). Every valid `(secret, v1)` pair is compared via `MessageDigest.isEqual` without short-circuiting.
- **Stateless Apache Shiro authentication & realm-bound verification proofs:** `PaymosWebhookAuthenticatingFilter` sets `DefaultSubjectContext.SESSION_CREATION_ENABLED = Boolean.FALSE`, never creates HTTP sessions, and never caches webhook authentication across requests (`isAccessAllowed` returns `false`). `PaymosWebhookRealm` disables Shiro authentication caching and verifies an ephemeral per-realm HMAC-SHA256 verification proof in its internal `CredentialsMatcher` rather than plaintext string equality or storing raw signing secrets inside `AuthenticationInfo`.
- **Bounded streaming body capture & replayability:** `CachedBodyHttpServletRequest` rejects oversized `Content-Length` headers before touching the servlet `InputStream` and enforces `maxBodyBytes` (`<= 1 MiB`) incrementally while streaming, returning HTTP `413 Payload Too Large` before unbounded buffering. Once verified, downstream Servlet, JAX-RS, or Spring controllers can re-read `getInputStream()` and `getReader()`.
- **Replay & idempotency protection:** `PaymosEventReplayStore` and `InMemoryPaymosEventReplayStore` key deliveries by `<live|test>:<event_id>` with bounded FIFO/TTL storage and ownership-token-guarded rollback if a downstream controller throws an exception before commit or returns HTTP `5xx`.
- **Strict RFC 8259 JSON & Paymos domain invariants:** `PaymosJson` parses payloads with zero third-party dependencies (`depth <= 32`, rejecting duplicate keys, `NaN`/`Infinity`, trailing content, and lone surrogates). `PaymosWebhookVerifier.validateDomainInvariants` enforces all 18 canonical Paymos events, 9 wire invoice statuses, `invoice.paid_late` terminal `expired`/`underpaid` + `paid_late_at > 0` preservation, 13 deposit vs. 11 withdrawal/Payment Channel networks (rejecting `NEAR`/`SUI` and chain IDs `-15`/`-21` on withdrawals and Payment Channels), signed negative non-EVM `chain_id` values (`-239`/`-3`/`-2`/`-15`/`-21`), numeric `applied_fee_percent`/`customer_fee_percent` (`0..100`), canonical string-only financial amounts (up to 18 decimal places), and Hosted Checkout URL allowlisting (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) bound to `invoice_id`.
- **Scrubbed RFC 9457 Problem Details:** All filter rejections return strict `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, scrubbed through single-pass O(N) `PaymosRedactor` with zero stack traces or secret echoes.
