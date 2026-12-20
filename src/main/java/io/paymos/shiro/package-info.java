/**
 * Apache Shiro 2.x (Jakarta EE) security integration for Paymos custodial crypto payment webhooks
 * and Merchant API v1 request signing ({@code https://api.paymos.io}).
 *
 * <p>Paymos is a custodial crypto payment processor with unified double-entry merchant balances
 * per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or KYB
 * gating Sandbox or Production at sign-up. It accepts 4 stablecoins ({@code USDT}, {@code USDC},
 * {@code USD1}, {@code DAI}; 2 invoice decimal places) and gold-backed {@code XAUT} (6 invoice
 * decimal places, strictly separate from stablecoins) across 13 mainnet deposit networks and
 * 11 withdrawal / Payment Channel networks ({@code NEAR} and {@code SUI} are deposit-only),
 * invoicing in 45 ISO 4217 fiat currencies or supported crypto assets.
 *
 * <p>Core Apache Shiro integration components:
 * <ul>
 *   <li>{@link io.paymos.shiro.PaymosWebhookAuthenticatingFilter}: Stateless Jakarta Servlet
 *       {@link org.apache.shiro.web.filter.authc.AuthenticatingFilter} with bounded streaming
 *       {@link io.paymos.shiro.CachedBodyHttpServletRequest} ({@code <= 1 MiB}), no HTTP session
 *       creation, strict {@code POST} / {@code application/json} / header framing guards, replay
 *       lease rollback on downstream errors or HTTP {@code 5xx}, and scrubbed RFC 9457
 *       {@code application/problem+json} rejections.</li>
 *   <li>{@link io.paymos.shiro.PaymosWebhookRealm}: {@link org.apache.shiro.realm.AuthorizingRealm}
 *       performing constant-time dual-secret {@code X-Webhook-Signature} verification with zero
 *       secret-presence oracle, realm-bound HMAC-SHA256 verification proof matching, Paymos domain
 *       invariant validation, optional {@link io.paymos.shiro.PaymosEventReplayStore} deduplication,
 *       and least-privilege Shiro role and wildcard permission mapping.</li>
 *   <li>{@link io.paymos.shiro.PaymosWebhookAuthenticationToken} and
 *       {@link io.paymos.shiro.PaymosWebhookPrincipal}: Redacted authentication token and immutable
 *       verified principal exposing event identity, amounts, network, signed {@code chain_id}, and
 *       Shiro roles/permissions.</li>
 *   <li>{@link io.paymos.shiro.PaymosMerchantSigner} and {@link io.paymos.shiro.PaymosSigner}:
 *       Canonical {@code Authorization: HMAC-SHA256} + {@code X-Request-Timestamp} signing for
 *       outgoing Paymos Merchant API v1 requests.</li>
 * </ul>
 */
package io.paymos.shiro;
