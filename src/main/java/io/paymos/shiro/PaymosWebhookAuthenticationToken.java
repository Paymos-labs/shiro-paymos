package io.paymos.shiro;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.shiro.authc.HostAuthenticationToken;

/**
 * Apache Shiro {@link org.apache.shiro.authc.AuthenticationToken} encapsulating an incoming
 * Paymos HTTP webhook delivery for stateless cryptographic verification by
 * {@link PaymosWebhookRealm}.
 *
 * <p>Security guarantees:
 * <ul>
 *   <li>Bounds raw payload size strictly to {@code <= 1 MiB} ({@link PaymosCatalog#MAX_WEBHOOK_PAYLOAD_BYTES}).</li>
 *   <li>{@link #getPrincipal()}, {@link #getCredentials()}, and {@link #toString()} NEVER expose
 *       raw webhook signing secrets, {@code X-Webhook-Signature} headers, or unredacted body bytes
 *       to Shiro audit logs or exception formatters.</li>
 * </ul>
 */
public final class PaymosWebhookAuthenticationToken implements HostAuthenticationToken {

    private static final long serialVersionUID = 1L;
    private static final HexFormat LOWER_HEX = HexFormat.of();

    /** Exact raw HTTP webhook body bytes ({@code <= 1 MiB}). */
    private final byte[] rawBody;
    /** Raw SHA-256 digest bytes of {@link #rawBody}. */
    private final byte[] rawBodySha256Bytes;
    /** Lowercase 64-character hex SHA-256 digest of {@link #rawBody}. */
    private final String rawBodySha256;
    /** Raw {@code X-Webhook-Signature} header value. */
    private final String signatureHeader;
    /** Scrubbed remote client host, or {@code null}. */
    private final String host;
    /** Optional expected environment override ({@code "live"}, {@code "sandbox"}, {@code "any"}), or {@code null}. */
    private final String expectedEnvironment;
    /** Optional explicit verification Unix epoch timestamp in seconds, or {@code null}. */
    private final Long receivedAtEpochSeconds;
    private transient volatile ReplayLease replayLease;
    private transient volatile PaymosProblemDetails failureProblem;

    /**
     * Package-private ownership-token lease handle allowing {@link PaymosWebhookAuthenticatingFilter}
     * to roll back a replay-store claim if downstream processing fails or returns HTTP 5xx.
     */
    static final class ReplayLease {
        private final PaymosEventReplayStore store;
        private final String deduplicationKey;
        private final String ownerToken;
        private final AtomicBoolean released = new AtomicBoolean(false);

        ReplayLease(PaymosEventReplayStore store, String deduplicationKey, String ownerToken) {
            this.store = store;
            this.deduplicationKey = deduplicationKey;
            this.ownerToken = ownerToken;
        }

        void rollbackOnce() {
            if (released.compareAndSet(false, true)) {
                try {
                    store.release(deduplicationKey, ownerToken);
                } catch (RuntimeException ignored) {
                    // Best-effort rollback; never mask downstream servlet failure.
                }
            }
        }
    }

    /**
     * Creates a webhook authentication token from raw UTF-8 body bytes and the
     * {@code X-Webhook-Signature} header value.
     *
     * @param rawBody exact raw HTTP webhook body bytes ({@code <= 1 MiB})
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param host optional remote client host
     */
    public PaymosWebhookAuthenticationToken(byte[] rawBody, String signatureHeader, String host) {
        this(rawBody, signatureHeader, host, null, null);
    }

    /**
     * Creates a webhook authentication token with an explicit optional expected environment
     * ({@code "live"}, {@code "sandbox"}, or {@code "any"}).
     *
     * @param rawBody exact raw HTTP webhook body bytes ({@code <= 1 MiB})
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param host optional remote client host
     * @param expectedEnvironment optional expected environment override, or {@code null}
     */
    public PaymosWebhookAuthenticationToken(
            byte[] rawBody,
            String signatureHeader,
            String host,
            String expectedEnvironment
    ) {
        this(rawBody, signatureHeader, host, expectedEnvironment, null);
    }

    /**
     * Creates a webhook authentication token with explicit optional expected environment and
     * deterministic verification timestamp (in positive Unix epoch seconds).
     *
     * @param rawBody exact raw HTTP webhook body bytes ({@code <= 1 MiB})
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param host optional remote client host
     * @param expectedEnvironment optional expected environment ({@code "live"}, {@code "sandbox"}, {@code "any"}, or {@code null})
     * @param receivedAtEpochSeconds optional explicit verification Unix timestamp, or {@code null} to use realm clock
     */
    public PaymosWebhookAuthenticationToken(
            byte[] rawBody,
            String signatureHeader,
            String host,
            String expectedEnvironment,
            Long receivedAtEpochSeconds
    ) {
        if (rawBody == null) {
            throw new IllegalArgumentException("rawBody must not be null.");
        }
        if (rawBody.length > PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "Webhook rawBody exceeds hard ceiling (" + PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES + " bytes).");
        }
        if (receivedAtEpochSeconds != null
                && (receivedAtEpochSeconds <= 0L || receivedAtEpochSeconds > PaymosCatalog.MAX_UNIX_TIMESTAMP)) {
            throw new IllegalArgumentException(
                    "receivedAtEpochSeconds must be a positive 1..12-digit Unix timestamp.");
        }
        this.rawBody = Arrays.copyOf(rawBody, rawBody.length);
        this.rawBodySha256Bytes = sha256(this.rawBody);
        this.rawBodySha256 = LOWER_HEX.formatHex(this.rawBodySha256Bytes);
        this.signatureHeader = signatureHeader;
        this.host = sanitizeHost(host);
        this.expectedEnvironment = normalizeOptionalEnvironment(expectedEnvironment);
        this.receivedAtEpochSeconds = receivedAtEpochSeconds;
    }

    /**
     * Convenience factory for UTF-8 JSON payloads in tests or programmatic invocations.
     *
     * @param rawBodyUtf8 exact UTF-8 webhook JSON body
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param host optional remote client host
     * @return new {@link PaymosWebhookAuthenticationToken}
     */
    public static PaymosWebhookAuthenticationToken ofUtf8(
            String rawBodyUtf8,
            String signatureHeader,
            String host
    ) {
        if (rawBodyUtf8 == null) {
            throw new IllegalArgumentException("rawBodyUtf8 must not be null.");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(rawBodyUtf8)) {
            throw new IllegalArgumentException("rawBodyUtf8 must not contain unpaired UTF-16 surrogates.");
        }
        return new PaymosWebhookAuthenticationToken(
                rawBodyUtf8.getBytes(StandardCharsets.UTF_8), signatureHeader, host);
    }

    /**
     * Returns a log-safe webhook body digest summary (never raw signature bytes or secrets).
     *
     * @return redacted principal summary
     */
    @Override
    public Object getPrincipal() {
        return "paymos-webhook:sha256:" + rawBodySha256.substring(0, 16);
    }

    /**
     * Returns a redacted digest marker so Shiro debug/audit logs never emit raw signatures or secrets.
     *
     * @return redacted credentials marker
     */
    @Override
    public Object getCredentials() {
        return "sha256:" + rawBodySha256;
    }

    /**
     * Returns the scrubbed remote host of the webhook delivery, or {@code null}.
     *
     * @return remote host or {@code null}
     */
    @Override
    public String getHost() {
        return host;
    }

    /**
     * Returns a defensive copy of the exact raw webhook body bytes.
     *
     * @return raw body bytes copy
     */
    public byte[] rawBody() {
        return Arrays.copyOf(rawBody, rawBody.length);
    }

    byte[] rawBodyUnsafe() {
        return rawBody;
    }

    byte[] rawBodySha256BytesUnsafe() {
        return rawBodySha256Bytes;
    }

    /**
     * Returns the lowercase 64-character hex SHA-256 digest of the raw body bytes.
     *
     * @return raw body SHA-256 hex digest
     */
    public String rawBodySha256() {
        return rawBodySha256;
    }

    /**
     * Returns the raw {@code X-Webhook-Signature} header value supplied on the request.
     *
     * @return signature header value, or {@code null}
     */
    public String signatureHeader() {
        return signatureHeader;
    }

    /**
     * Returns the optional expected environment override ({@code "live"}, {@code "sandbox"}, or {@code "any"}),
     * or {@code null} to inherit the realm's default setting.
     *
     * @return expected environment override or {@code null}
     */
    public String expectedEnvironment() {
        return expectedEnvironment;
    }

    /**
     * Returns the optional explicit verification Unix timestamp in seconds, or {@code null}.
     *
     * @return explicit epoch seconds or {@code null}
     */
    public Long receivedAtEpochSeconds() {
        return receivedAtEpochSeconds;
    }

    void attachReplayLease(ReplayLease lease) {
        this.replayLease = lease;
    }

    ReplayLease replayLease() {
        return replayLease;
    }

    void attachFailureProblem(PaymosProblemDetails problem) {
        this.failureProblem = problem;
    }

    PaymosProblemDetails failureProblem() {
        return failureProblem;
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
        }
    }

    private static String sanitizeHost(String rawHost) {
        if (rawHost == null || rawHost.isBlank()) {
            return null;
        }
        String cleaned = PaymosRedactor.redactAndTruncate(rawHost, 128);
        return cleaned.isEmpty() ? null : cleaned;
    }

    private static String normalizeOptionalEnvironment(String env) {
        if (env == null || env.isBlank()) {
            return null;
        }
        String normalized = env.trim().toLowerCase(Locale.ROOT);
        if ("live".equals(normalized) || "sandbox".equals(normalized) || "any".equals(normalized)) {
            return normalized;
        }
        throw new IllegalArgumentException(
                "expectedEnvironment must be 'live', 'sandbox', 'any', or null.");
    }

    @Override
    public String toString() {
        return "PaymosWebhookAuthenticationToken[bodyBytes=" + rawBody.length
                + ", bodySha256=" + rawBodySha256.substring(0, 16) + "..."
                + ", signatureHeader=" + (signatureHeader != null && !signatureHeader.isEmpty() ? PaymosRedactor.REDACTED : "(absent)")
                + ", host=" + (host != null ? host : "(none)")
                + ", expectedEnvironment=" + (expectedEnvironment != null ? expectedEnvironment : "(realm-default)")
                + "]";
    }
}
