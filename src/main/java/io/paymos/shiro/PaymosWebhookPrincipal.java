package io.paymos.shiro;

import java.io.Serializable;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Immutable, {@link Serializable} Apache Shiro principal representing a cryptographically verified
 * and domain-validated Paymos webhook delivery.
 *
 * <p>Exposed as the primary principal of {@code SecurityUtils.getSubject()} after
 * {@link PaymosWebhookRealm} authenticates a {@link PaymosWebhookAuthenticationToken}, and attached
 * to the servlet request attribute {@link PaymosWebhookAuthenticatingFilter#REQUEST_ATTRIBUTE_PRINCIPAL}.
 * {@link #toString()} never includes signing secrets or raw payload bodies.
 */
public final class PaymosWebhookPrincipal implements Serializable {

    private static final long serialVersionUID = 1L;

    /** Canonical Shiro role granted to every cryptographically verified Paymos webhook Subject. */
    public static final String ROLE_WEBHOOK = "paymos:webhook";

    /** Canonical Shiro role granted to Production ({@code is_test == false}) webhook deliveries. */
    public static final String ROLE_ENV_LIVE = "paymos:env:live";

    /** Canonical Shiro role granted to Sandbox ({@code is_test == true}) webhook deliveries. */
    public static final String ROLE_ENV_SANDBOX = "paymos:env:sandbox";

    /** Canonical webhook delivery identifier ({@code event_id}). */
    private final String eventId;
    /** Canonical wire event type ({@code event_type}). */
    private final String eventType;
    /** Positive webhook schema version. */
    private final int version;
    /** {@code true} for Sandbox deliveries, {@code false} for Production deliveries. */
    private final boolean isTest;
    /** Environment label ({@code "live"} or {@code "sandbox"}). */
    private final String environment;
    /** Occurrence Unix epoch timestamp in seconds. */
    private final long occurredAt;
    /** Verified signature {@code t=} Unix epoch timestamp in seconds. */
    private final long verifiedAt;
    /** Canonical primary resource identifier. */
    private final String resourceId;
    /** Canonical {@code invoice_id}, or {@code null}. */
    private final String invoiceId;
    /** Canonical {@code withdrawal_id}, or {@code null}. */
    private final String withdrawalId;
    /** Canonical {@code refund_id}, or {@code null}. */
    private final String refundId;
    /** Canonical {@code payment_channel_id} or {@code channel_id}, or {@code null}. */
    private final String channelId;
    /** Merchant external order or channel reference, or {@code null}. */
    private final String externalOrderId;
    /** Canonical wire status token, or {@code null}. */
    private final String status;
    /** Normalized currency or crypto asset symbol, or {@code null}. */
    private final String currency;
    /** Canonical decimal amount string (up to 18 decimal places), or {@code null}. */
    private final String amount;
    /** Normalized blockchain network wire code, or {@code null}. */
    private final String network;
    /** Signed Paymos {@code chain_id} (including negative non-EVM IDs), or {@code null}. */
    private final Long chainId;
    /** Allowlisted Hosted Checkout URL bound to {@code invoiceId}, or {@code null}. */
    private final String hostedCheckoutUrl;
    /** Write-once late-payment Unix epoch timestamp in seconds, or {@code null}. */
    private final Long paidLateAt;
    /** Write-once completion Unix epoch timestamp in seconds, or {@code null}. */
    private final Long completedAt;
    /** Lowercase 64-character hex SHA-256 digest of the verified raw HTTP body. */
    private final String rawBodySha256;
    /** Zero-based index of the matching signing secret. */
    private final int matchedSecretIndex;
    /** Zero-based index of the matching {@code v1=} signature. */
    private final int matchedSignatureIndex;
    /** {@code true} if the replay store allowed a duplicate delivery in non-rejecting mode. */
    private final boolean duplicate;

    /**
     * Constructs an immutable verified Paymos webhook principal.
     *
     * @param eventId canonical delivery identifier ({@code event_id})
     * @param eventType canonical wire event type ({@code event_type})
     * @param version positive webhook schema version
     * @param isTest {@code true} for Sandbox, {@code false} for Production
     * @param occurredAt positive event occurrence Unix epoch seconds
     * @param verifiedAt positive verified signature {@code t=} Unix epoch seconds
     * @param resourceId canonical primary resource identifier
     * @param invoiceId canonical {@code invoice_id}, or {@code null}
     * @param withdrawalId canonical {@code withdrawal_id}, or {@code null}
     * @param refundId canonical {@code refund_id}, or {@code null}
     * @param channelId canonical {@code payment_channel_id} / {@code channel_id}, or {@code null}
     * @param externalOrderId merchant external order or channel reference, or {@code null}
     * @param status canonical wire status token, or {@code null}
     * @param currency normalized currency or crypto asset symbol, or {@code null}
     * @param amount canonical decimal amount string (up to 18 decimal places), or {@code null}
     * @param network normalized blockchain network wire code, or {@code null}
     * @param chainId signed chain ID (including negative non-EVM IDs), or {@code null}
     * @param hostedCheckoutUrl validated Hosted Checkout URL bound to {@code invoiceId}, or {@code null}
     * @param paidLateAt positive late-payment Unix timestamp, or {@code null}
     * @param completedAt positive completion Unix timestamp, or {@code null}
     * @param rawBodySha256 lowercase 64-char hex SHA-256 digest of the verified raw body
     * @param matchedSecretIndex zero-based index of the matching signing secret
     * @param matchedSignatureIndex zero-based index of the matching {@code v1=} signature
     * @param duplicate {@code true} if the replay store observed a duplicate delivery in non-rejecting mode
     */
    public PaymosWebhookPrincipal(
            String eventId,
            String eventType,
            int version,
            boolean isTest,
            long occurredAt,
            long verifiedAt,
            String resourceId,
            String invoiceId,
            String withdrawalId,
            String refundId,
            String channelId,
            String externalOrderId,
            String status,
            String currency,
            String amount,
            String network,
            Long chainId,
            String hostedCheckoutUrl,
            Long paidLateAt,
            Long completedAt,
            String rawBodySha256,
            int matchedSecretIndex,
            int matchedSignatureIndex,
            boolean duplicate
    ) {
        this.eventId = Objects.requireNonNull(eventId, "eventId");
        this.eventType = Objects.requireNonNull(eventType, "eventType");
        if (version < 1) {
            throw new IllegalArgumentException("version must be >= 1.");
        }
        if (occurredAt <= 0L || occurredAt > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            throw new IllegalArgumentException("occurredAt must be a positive 1..12-digit Unix timestamp.");
        }
        if (verifiedAt <= 0L || verifiedAt > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            throw new IllegalArgumentException("verifiedAt must be a positive 1..12-digit Unix timestamp.");
        }
        if (amount != null && !PaymosCatalog.isValidDecimalAmountString(amount)) {
            throw new IllegalArgumentException(
                    "amount must be null or a canonical non-negative decimal string (up to 18 decimal places).");
        }
        if (rawBodySha256 == null || rawBodySha256.length() != 64) {
            throw new IllegalArgumentException("rawBodySha256 must be a 64-character lowercase hex SHA-256 digest.");
        }
        if (hostedCheckoutUrl != null) {
            if (invoiceId != null && !invoiceId.isBlank()) {
                PaymosCheckoutUrl.validateBoundToInvoice(hostedCheckoutUrl, invoiceId);
            } else {
                PaymosCheckoutUrl.validate(hostedCheckoutUrl);
            }
        }
        this.version = version;
        this.isTest = isTest;
        this.environment = isTest ? "sandbox" : "live";
        this.occurredAt = occurredAt;
        this.verifiedAt = verifiedAt;
        this.resourceId = Objects.requireNonNull(resourceId, "resourceId");
        this.invoiceId = invoiceId;
        this.withdrawalId = withdrawalId;
        this.refundId = refundId;
        this.channelId = channelId;
        this.externalOrderId = externalOrderId;
        this.status = status;
        this.currency = currency;
        this.amount = amount;
        this.network = network;
        this.chainId = chainId;
        this.hostedCheckoutUrl = hostedCheckoutUrl;
        this.paidLateAt = paidLateAt;
        this.completedAt = completedAt;
        this.rawBodySha256 = rawBodySha256;
        this.matchedSecretIndex = matchedSecretIndex;
        this.matchedSignatureIndex = matchedSignatureIndex;
        this.duplicate = duplicate;
    }

    /**
     * Returns the canonical webhook delivery identifier ({@code event_id}).
     *
     * @return delivery identifier
     */
    public String eventId() {
        return eventId;
    }

    /**
     * Returns one of the 18 canonical Paymos wire webhook event types.
     *
     * @return wire event type
     */
    public String eventType() {
        return eventType;
    }

    /**
     * Returns the parsed {@link PaymosCatalog.WebhookEventType} enum, or {@code null}.
     *
     * @return parsed event type enum or {@code null}
     */
    public PaymosCatalog.WebhookEventType parsedEventType() {
        return PaymosCatalog.WebhookEventType.fromWireValue(eventType);
    }

    /**
     * Returns the positive webhook schema version.
     *
     * @return schema version
     */
    public int version() {
        return version;
    }

    /**
     * Returns {@code true} for Sandbox deliveries ({@code is_test == true}), {@code false} for Production.
     *
     * @return {@code true} for Sandbox
     */
    public boolean isTest() {
        return isTest;
    }

    /**
     * Returns {@code "live"} for Production or {@code "sandbox"} for Sandbox deliveries.
     *
     * @return canonical environment label
     */
    public String environment() {
        return environment;
    }

    /**
     * Returns the positive Unix epoch timestamp in seconds when the event occurred.
     *
     * @return occurrence Unix seconds
     */
    public long occurredAt() {
        return occurredAt;
    }

    /**
     * Returns the verified {@code t=} Unix epoch timestamp in seconds from {@code X-Webhook-Signature}.
     *
     * @return verified signature timestamp
     */
    public long verifiedAt() {
        return verifiedAt;
    }

    /**
     * Returns the canonical primary resource identifier ({@code invoice_id}, {@code withdrawal_id},
     * {@code refund_id}, {@code payment_channel_id}, {@code channel_id}, {@code id}, or {@code eventId}).
     *
     * @return resource identifier
     */
    public String resourceId() {
        return resourceId;
    }

    /**
     * Returns the canonical {@code invoice_id}, or {@code null}.
     *
     * @return invoice ID or {@code null}
     */
    public String invoiceId() {
        return invoiceId;
    }

    /**
     * Returns the canonical {@code withdrawal_id}, or {@code null}.
     *
     * @return withdrawal ID or {@code null}
     */
    public String withdrawalId() {
        return withdrawalId;
    }

    /**
     * Returns the canonical {@code refund_id}, or {@code null}.
     *
     * @return refund ID or {@code null}
     */
    public String refundId() {
        return refundId;
    }

    /**
     * Returns the canonical {@code payment_channel_id} or {@code channel_id}, or {@code null}.
     *
     * @return payment channel ID or {@code null}
     */
    public String channelId() {
        return channelId;
    }

    /**
     * Returns the merchant external order or channel reference, or {@code null}.
     *
     * @return external order ID or {@code null}
     */
    public String externalOrderId() {
        return externalOrderId;
    }

    /**
     * Returns the canonical wire status token, or {@code null}.
     *
     * @return status token or {@code null}
     */
    public String status() {
        return status;
    }

    /**
     * Parses {@link #status()} into {@link PaymosCatalog.InvoiceStatus}, or {@code null}.
     *
     * @return parsed invoice status or {@code null}
     */
    public PaymosCatalog.InvoiceStatus parsedInvoiceStatus() {
        return status == null ? null : PaymosCatalog.InvoiceStatus.fromWireValue(status);
    }

    /**
     * Returns the normalized currency or crypto asset symbol, or {@code null}.
     *
     * @return currency symbol or {@code null}
     */
    public String currency() {
        return currency;
    }

    /**
     * Returns the canonical decimal amount string (up to 18 decimal places), or {@code null}.
     *
     * @return canonical decimal amount string or {@code null}
     */
    public String amount() {
        return amount;
    }

    /**
     * Parses {@link #amount()} into an exact arbitrary-precision {@link BigDecimal}.
     *
     * @return exact {@link BigDecimal} amount, or {@link Optional#empty()} when absent
     */
    public Optional<BigDecimal> amountAsBigDecimal() {
        if (amount == null || !PaymosCatalog.isValidDecimalAmountString(amount)) {
            return Optional.empty();
        }
        return Optional.of(new BigDecimal(amount));
    }

    /**
     * Returns the normalized blockchain network wire code, or {@code null}.
     *
     * @return network code or {@code null}
     */
    public String network() {
        return network;
    }

    /**
     * Returns the signed Paymos {@code chain_id} (including negative non-EVM IDs such as
     * {@code -239} TON, {@code -3} TON testnet, {@code -2} SOL, {@code -15} NEAR, {@code -21} SUI),
     * or {@code null}.
     *
     * @return signed chain ID or {@code null}
     */
    public Long chainId() {
        return chainId;
    }

    /**
     * Returns the strictly allowlisted Hosted Checkout URL bound to {@code invoiceId}, or {@code null}.
     *
     * @return allowlisted Hosted Checkout URL or {@code null}
     */
    public String hostedCheckoutUrl() {
        return hostedCheckoutUrl;
    }

    /**
     * Returns the positive late-payment Unix timestamp ({@code paid_late_at}), or {@code null}.
     *
     * @return {@code paid_late_at} or {@code null}
     */
    public Long paidLateAt() {
        return paidLateAt;
    }

    /**
     * Returns the positive completion Unix timestamp ({@code completed_at}), or {@code null}.
     *
     * @return {@code completed_at} or {@code null}
     */
    public Long completedAt() {
        return completedAt;
    }

    /**
     * Returns the lowercase 64-character hex SHA-256 digest of the verified raw HTTP body bytes.
     *
     * @return raw body SHA-256 hex digest
     */
    public String rawBodySha256() {
        return rawBodySha256;
    }

    byte[] rawBodySha256AsciiBytes() {
        return rawBodySha256.getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Returns the zero-based index of the signing secret that verified this delivery.
     *
     * @return matched secret index
     */
    public int matchedSecretIndex() {
        return matchedSecretIndex;
    }

    /**
     * Returns the zero-based index of the {@code v1=} signature that verified this delivery.
     *
     * @return matched signature index
     */
    public int matchedSignatureIndex() {
        return matchedSignatureIndex;
    }

    /**
     * Returns {@code true} if the replay store marked this delivery as a duplicate in non-rejecting mode.
     *
     * @return {@code true} when duplicate
     */
    public boolean isDuplicate() {
        return duplicate;
    }

    /**
     * Returns the environment-isolated delivery deduplication key {@code <live|test>:<event_id>}.
     *
     * @return environment-isolated deduplication key
     */
    public String eventDeduplicationKey() {
        return (isTest ? "test:" : "live:") + eventId;
    }

    /**
     * Returns the immutable set of Apache Shiro roles mapped for this verified delivery:
     * {@code paymos:webhook} and either {@code paymos:env:live} or {@code paymos:env:sandbox}.
     *
     * @return immutable Shiro roles set
     */
    public Set<String> shiroRoles() {
        Set<String> roles = new LinkedHashSet<>(2);
        roles.add(ROLE_WEBHOOK);
        roles.add(isTest ? ROLE_ENV_SANDBOX : ROLE_ENV_LIVE);
        return Collections.unmodifiableSet(roles);
    }

    /**
     * Returns the immutable least-privilege set of Apache Shiro wildcard permissions mapped for
     * this verified delivery:
     * <ul>
     *   <li>{@code paymos:event:<colon_event_type>} (for example {@code paymos:event:invoice:paid}
     *       or {@code paymos:event:payment_channel:deposit:confirmed})</li>
     *   <li>{@code paymos:env:<live|sandbox>:<colon_event_type>} (for example
     *       {@code paymos:env:live:invoice:paid})</li>
     *   <li>{@code paymos:category:<invoice|withdrawal|payment_channel>}</li>
     * </ul>
     *
     * @return immutable Shiro wildcard permission strings
     */
    public Set<String> shiroPermissions() {
        String colonEvent = eventType.replace('.', ':');
        Set<String> perms = new LinkedHashSet<>(3);
        perms.add("paymos:event:" + colonEvent);
        perms.add("paymos:env:" + environment + ":" + colonEvent);
        PaymosCatalog.WebhookEventType parsed = parsedEventType();
        if (parsed != null) {
            perms.add("paymos:category:" + parsed.category());
        }
        return Collections.unmodifiableSet(perms);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof PaymosWebhookPrincipal other)) {
            return false;
        }
        return version == other.version
                && isTest == other.isTest
                && occurredAt == other.occurredAt
                && verifiedAt == other.verifiedAt
                && matchedSecretIndex == other.matchedSecretIndex
                && matchedSignatureIndex == other.matchedSignatureIndex
                && duplicate == other.duplicate
                && Objects.equals(eventId, other.eventId)
                && Objects.equals(eventType, other.eventType)
                && Objects.equals(resourceId, other.resourceId)
                && Objects.equals(invoiceId, other.invoiceId)
                && Objects.equals(withdrawalId, other.withdrawalId)
                && Objects.equals(refundId, other.refundId)
                && Objects.equals(channelId, other.channelId)
                && Objects.equals(externalOrderId, other.externalOrderId)
                && Objects.equals(status, other.status)
                && Objects.equals(currency, other.currency)
                && Objects.equals(amount, other.amount)
                && Objects.equals(network, other.network)
                && Objects.equals(chainId, other.chainId)
                && Objects.equals(hostedCheckoutUrl, other.hostedCheckoutUrl)
                && Objects.equals(paidLateAt, other.paidLateAt)
                && Objects.equals(completedAt, other.completedAt)
                && Objects.equals(rawBodySha256, other.rawBodySha256);
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                eventId, eventType, version, isTest, occurredAt, verifiedAt, resourceId,
                invoiceId, withdrawalId, refundId, channelId, externalOrderId, status,
                currency, amount, network, chainId, hostedCheckoutUrl, paidLateAt,
                completedAt, rawBodySha256, matchedSecretIndex, matchedSignatureIndex, duplicate
        );
    }

    @Override
    public String toString() {
        return "PaymosWebhookPrincipal[eventId=" + eventId
                + ", eventType=" + eventType
                + ", environment=" + environment
                + ", occurredAt=" + occurredAt
                + ", verifiedAt=" + verifiedAt
                + ", resourceId=" + resourceId
                + ", status=" + status
                + ", currency=" + currency
                + ", amount=" + amount
                + ", network=" + network
                + ", chainId=" + chainId
                + ", bodySha256=" + rawBodySha256.substring(0, 16) + "..."
                + ", duplicate=" + duplicate
                + "]";
    }
}
