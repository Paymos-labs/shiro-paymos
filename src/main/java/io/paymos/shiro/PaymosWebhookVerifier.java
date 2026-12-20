package io.paymos.shiro;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Fail-closed offline constant-time verifier, domain-invariant validator, and test-header
 * generator for Paymos {@code X-Webhook-Signature} headers.
 *
 * <p>Implements the exact Paymos webhook verification contract:
 * <ul>
 *   <li>Header: strictly {@code X-Webhook-Signature} ({@code t={unix},v1={64-lower-hex}[,v1=...]})
 *       with strict header-map alias rejection</li>
 *   <li>Signing secret: strict lowercase {@code whsec_*} prefix, supporting primary + optional
 *       secondary rotation secret</li>
 *   <li>Signed payload: {@code HMAC-SHA256(secret, "{t}.{raw_utf8_body}")}</li>
 *   <li>Constant-time {@link MessageDigest#isEqual(byte[], byte[])} evaluated across ALL
 *       {@code (secret, v1)} pairs without early exit</li>
 *   <li>Replay protection tolerance strictly bounded to {@code 0..86400} seconds ({@code t > 0})</li>
 *   <li>Domain invariants: exact 18 canonical events; exact 9 wire invoice statuses;
 *       {@code paid_late_at} positive Unix integer allowed ONLY on {@code expired}/{@code underpaid}
 *       invoices (and required on {@code invoice.paid_late}); {@code completed_at} positive Unix
 *       integer when non-null; {@code withdrawal.*} and {@code payment_channel.*} reject deposit-only
 *       {@code NEAR}/{@code SUI} (and chain IDs {@code -15}/{@code -21}) across {@code data},
 *       {@code data.order}, {@code data.payment}, and {@code data.networks[]}; signed {@code chain_id}
 *       validation including negative {@code -239}/{@code -3}/{@code -2}/{@code -15}/{@code -21} and
 *       cross-object network consistency; numeric {@code applied_fee_percent} ({@code 0..100});
 *       canonical string-only financial amount fields (zero raw JSON floats, including
 *       {@code data.networks[].tokens[].minimum_deposit}); and Hosted Checkout URL allowlisting bound
 *       strictly to {@code invoice_id}</li>
 * </ul>
 */
public final class PaymosWebhookVerifier {

    /** Strict lowercase prefix required for Paymos webhook signing secrets. */
    public static final String WEBHOOK_SECRET_PREFIX = "whsec_";

    /** Maximum accepted {@code v1=} signature entries per header. */
    public static final int MAX_V1_SIGNATURES = 16;

    /** Maximum accepted candidate signing secrets per verification call. */
    public static final int MAX_SECRETS = 16;

    /** Maximum accepted signing secret length in characters. */
    public static final int MAX_SECRET_LENGTH = 512;

    /** Maximum accepted {@code X-Webhook-Signature} header size in UTF-8 bytes. */
    public static final int MAX_HEADER_BYTES = PaymosCatalog.MAX_WEBHOOK_HEADER_BYTES;

    /** Hard ceiling for raw webhook body verification in bytes (1 MiB). */
    public static final int MAX_PAYLOAD_BYTES = PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES;

    private static final BigDecimal HUNDRED = BigDecimal.valueOf(100L);
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();
    private static final byte[] DUMMY_TIMING_KEY_BYTES =
            "paymos-constant-work-timing-pad-00".getBytes(StandardCharsets.UTF_8);

    private PaymosWebhookVerifier() {
    }

    /** Specific fail-closed reason a webhook verification or domain validation failed. */
    public enum FailureReason {
        /** Configured signing secret is missing, malformed, or lacks the {@code whsec_} prefix. */
        INVALID_SECRET,
        /** More than {@value #MAX_SECRETS} candidate signing secrets were configured. */
        TOO_MANY_SECRETS,
        /** Verification clock timestamp is null or outside valid positive Unix seconds. */
        INVALID_CLOCK,
        /** Replay tolerance is null or outside {@code 0..86400} seconds. */
        INVALID_TOLERANCE,
        /** Raw payload is null or contains unpaired UTF-16 surrogates. */
        INVALID_PAYLOAD,
        /** Raw payload exceeds the configured or hard 1 MiB byte cap. */
        PAYLOAD_TOO_LARGE,
        /** A non-canonical signature header alias was supplied. */
        FORBIDDEN_HEADER_ALIAS,
        /** Required {@code X-Webhook-Signature} header is missing, duplicated, or malformed. */
        MALFORMED_HEADER,
        /** Signature timestamp {@code t} is outside the configured replay tolerance window. */
        TIMESTAMP_SKEW,
        /** None of the {@code v1=} signatures matched the exact raw payload bytes. */
        SIGNATURE_MISMATCH,
        /** Payload failed strict RFC 8259 JSON parsing or lacked required envelope fields. */
        INVALID_ENVELOPE,
        /** Parsed envelope violated a Paymos Merchant API domain invariant. */
        DOMAIN_VIOLATION,
        /** Required {@code X-Webhook-Signature} header was not present on the request. */
        MISSING_SIGNATURE,
        /** Multiple {@code X-Webhook-Signature} headers were supplied on the request. */
        DUPLICATE_SIGNATURE_HEADER,
        /** HTTP {@code Content-Length} header was malformed, duplicated, or conflicted with {@code Transfer-Encoding}. */
        INVALID_CONTENT_LENGTH,
        /** HTTP {@code Transfer-Encoding} header was malformed or unsupported. */
        INVALID_TRANSFER_ENCODING,
        /** HTTP {@code Content-Encoding} header was non-identity (compressed webhook body rejected). */
        UNSUPPORTED_CONTENT_ENCODING,
        /** HTTP {@code Content-Type} header was missing or not {@code application/json}. */
        UNSUPPORTED_MEDIA_TYPE
    }

    /**
     * Parsed canonical Paymos webhook event envelope.
     *
     * @param eventId canonical delivery identifier ({@code event_id})
     * @param eventType canonical wire event type ({@code event_type})
     * @param version positive schema version ({@code version})
     * @param occurredAt positive Unix epoch seconds ({@code occurred_at})
     * @param data parsed immutable {@code data} object map
     */
    public record ParsedEvent(
            String eventId,
            String eventType,
            int version,
            long occurredAt,
            Map<String, Object> data
    ) {
        /**
         * Returns the explicit {@code data.is_test} boolean, or {@code null} when omitted.
         *
         * @return explicit {@code is_test} flag or {@code null}
         */
        public Boolean isTestFlag() {
            return PaymosJson.getBoolean(data, "is_test");
        }

        /**
         * Returns the {@code is_test} boolean from {@code data} when present, or {@code false} if omitted.
         *
         * @return {@code true} for sandbox events, {@code false} otherwise
         */
        public boolean isTest() {
            Boolean flag = isTestFlag();
            return Boolean.TRUE.equals(flag);
        }

        /**
         * Extracts the canonical resource identifier ({@code invoice_id}, {@code withdrawal_id},
         * {@code payment_channel_id}, {@code channel_id}, or {@code id}), falling back to {@code eventId}.
         *
         * @return non-null canonical resource identifier
         */
        public String resourceId() {
            String candidate = firstNonBlank(
                    PaymosJson.getString(data, "invoice_id"),
                    PaymosJson.getString(data, "withdrawal_id"),
                    PaymosJson.getString(data, "refund_id"),
                    PaymosJson.getString(data, "payment_channel_id"),
                    PaymosJson.getString(data, "channel_id"),
                    PaymosJson.getString(data, "id")
            );
            return candidate != null ? candidate : eventId;
        }
    }

    /**
     * Structured outcome of verifying a Paymos {@code X-Webhook-Signature} header and raw body.
     *
     * @param valid {@code true} when signature and timestamp verification succeeded
     * @param reason failure reason when {@code valid} is {@code false}, else {@code null}
     * @param message safe diagnostic message free of raw secrets
     * @param timestamp parsed signature {@code t=} Unix epoch seconds, or {@code null}
     * @param matchedSecretIndex zero-based index of the matching candidate secret, or {@code null}
     * @param matchedSignatureIndex zero-based index of the matching {@code v1=} signature, or {@code null}
     * @param event parsed canonical envelope when payload is valid JSON, or {@code null}
     */
    public record VerificationResult(
            boolean valid,
            FailureReason reason,
            String message,
            Long timestamp,
            Integer matchedSecretIndex,
            Integer matchedSignatureIndex,
            ParsedEvent event
    ) {
        /**
         * Constructs a successful verification outcome.
         *
         * @param timestamp parsed signature timestamp
         * @param secretIndex matching secret index
         * @param signatureIndex matching {@code v1=} index
         * @param event parsed envelope or {@code null}
         * @param message diagnostic summary
         * @return successful {@link VerificationResult}
         */
        public static VerificationResult ok(
                long timestamp,
                int secretIndex,
                int signatureIndex,
                ParsedEvent event,
                String message
        ) {
            return new VerificationResult(true, null, message, timestamp, secretIndex, signatureIndex, event);
        }

        /**
         * Constructs a failed verification outcome.
         *
         * @param reason failure category
         * @param message safe diagnostic detail
         * @param timestamp parsed signature timestamp when available, or {@code null}
         * @return failed {@link VerificationResult}
         */
        public static VerificationResult fail(FailureReason reason, String message, Long timestamp) {
            return new VerificationResult(false, reason, message, timestamp, null, null, null);
        }
    }

    /**
     * Outcome of domain-invariant validation on a parsed Paymos webhook event.
     *
     * @param valid {@code true} if all domain invariants passed
     * @param code machine-readable error code when {@code valid} is {@code false}, else {@code null}
     * @param message safe diagnostic detail when {@code valid} is {@code false}, else {@code null}
     */
    public record DomainCheckResult(boolean valid, String code, String message) {
        /**
         * Constructs a passing domain-invariant result.
         *
         * @return passing {@link DomainCheckResult}
         */
        public static DomainCheckResult ok() {
            return new DomainCheckResult(true, null, null);
        }

        /**
         * Constructs a failing domain-invariant result.
         *
         * @param code machine-readable error code
         * @param message safe diagnostic detail
         * @return failing {@link DomainCheckResult}
         */
        public static DomainCheckResult fail(String code, String message) {
            return new DomainCheckResult(false, code, message);
        }
    }

    private record ParsedHeader(long timestamp, List<byte[]> validDigests) {
    }

    record HeaderExtraction(
            String signatureHeader,
            boolean missingSignatureHeader,
            FailureReason failureReason,
            String failureMessage
    ) {
    }

    /**
     * Structured outcome of pre-body HTTP header framing and signature-header inspection.
     *
     * @param valid {@code true} if headers passed all framing, media-type, and signature-header checks
     * @param signatureHeader extracted single {@code X-Webhook-Signature} value when {@code valid}
     * @param declaredContentLength parsed {@code Content-Length} byte count, or {@code null} when absent
     * @param failureReason failure category when {@code valid} is {@code false}, else {@code null}
     * @param failureMessage safe diagnostic message free of secrets when {@code valid} is {@code false}
     */
    public record HttpHeaderInspection(
            boolean valid,
            String signatureHeader,
            Long declaredContentLength,
            FailureReason failureReason,
            String failureMessage
    ) {
        static HttpHeaderInspection ok(String signatureHeader, Long declaredContentLength) {
            return new HttpHeaderInspection(true, signatureHeader, declaredContentLength, null, null);
        }

        static HttpHeaderInspection fail(FailureReason reason, String message) {
            return new HttpHeaderInspection(false, null, null, reason, message);
        }
    }

    /**
     * Verifies a webhook using one {@code whsec_*} secret, current UTC clock, and 300s tolerance.
     *
     * @param secret webhook signing secret
     * @param signatureHeader {@code X-Webhook-Signature} header value
     * @param rawBody exact raw UTF-8 request body bytes
     * @return structured verification result
     */
    public static VerificationResult verify(String secret, String signatureHeader, byte[] rawBody) {
        return verify(
                secret,
                null,
                signatureHeader,
                rawBody,
                Long.valueOf(Instant.now().getEpochSecond()),
                Long.valueOf(PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        );
    }

    /**
     * Verifies a webhook using primary and optional rotated secondary {@code whsec_*} secrets.
     *
     * @param primarySecret primary signing secret
     * @param secondarySecret optional previous rotated signing secret
     * @param signatureHeader {@code X-Webhook-Signature} header value
     * @param rawBody exact raw UTF-8 request body bytes
     * @return structured verification result
     */
    public static VerificationResult verify(
            String primarySecret,
            String secondarySecret,
            String signatureHeader,
            byte[] rawBody
    ) {
        return verify(
                primarySecret,
                secondarySecret,
                signatureHeader,
                rawBody,
                Long.valueOf(Instant.now().getEpochSecond()),
                Long.valueOf(PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        );
    }

    /**
     * Verifies a webhook from a UTF-8 string body.
     *
     * @param primarySecret primary signing secret
     * @param secondarySecret optional secondary signing secret
     * @param signatureHeader {@code X-Webhook-Signature} header value
     * @param rawBody raw UTF-8 payload string
     * @param nowSeconds current epoch seconds for replay protection
     * @param toleranceSeconds allowed timestamp skew in seconds ({@code 0..86400})
     * @return structured verification result
     */
    public static VerificationResult verify(
            String primarySecret,
            String secondarySecret,
            String signatureHeader,
            String rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        if (rawBody == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload must not be null.",
                    null
            );
        }
        if (rawBody.length() > MAX_PAYLOAD_BYTES) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size (" + MAX_PAYLOAD_BYTES + " bytes).",
                    null
            );
        }
        if (PaymosRedactor.containsUnpairedSurrogate(rawBody)) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload must not contain unpaired UTF-16 surrogates.",
                    null
            );
        }
        byte[] payloadBytes = rawBody.getBytes(StandardCharsets.UTF_8);
        return verify(primarySecret, secondarySecret, signatureHeader, payloadBytes, nowSeconds, toleranceSeconds);
    }

    /**
     * Verifies a webhook using primary and optional secondary {@code whsec_*} secrets.
     *
     * @param primarySecret primary signing secret
     * @param secondarySecret optional secondary signing secret
     * @param signatureHeader {@code X-Webhook-Signature} header value
     * @param rawBody exact raw UTF-8 payload bytes
     * @param nowSeconds current epoch seconds for replay protection
     * @param toleranceSeconds allowed timestamp skew in seconds ({@code 0..86400})
     * @return structured verification result
     */
    public static VerificationResult verify(
            String primarySecret,
            String secondarySecret,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        return verify(primarySecret, secondarySecret, signatureHeader, rawBody, nowSeconds, toleranceSeconds, MAX_PAYLOAD_BYTES);
    }

    /**
     * Verifies a webhook using primary and optional secondary secrets with an explicit max payload byte cap.
     *
     * @param primarySecret primary signing secret
     * @param secondarySecret optional secondary signing secret
     * @param signatureHeader {@code X-Webhook-Signature} header value
     * @param rawBody exact raw UTF-8 payload bytes
     * @param nowSeconds current epoch seconds for replay protection
     * @param toleranceSeconds allowed timestamp skew in seconds ({@code 0..86400})
     * @param maxPayloadBytes maximum accepted payload size in bytes ({@code 1..1048576})
     * @return structured verification result
     */
    public static VerificationResult verify(
            String primarySecret,
            String secondarySecret,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds,
            int maxPayloadBytes
    ) {
        List<String> candidateSecrets = new ArrayList<>(2);
        if (primarySecret != null) {
            candidateSecrets.add(primarySecret);
        }
        if (secondarySecret != null && !secondarySecret.isEmpty()) {
            candidateSecrets.add(secondarySecret);
        }
        return verify(candidateSecrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds, maxPayloadBytes);
    }

    /**
     * Verifies a webhook from an HTTP single-value header map with strict alias rejection.
     *
     * @param primarySecret primary signing secret
     * @param secondarySecret optional secondary signing secret
     * @param headers single-value HTTP header map
     * @param rawBody exact raw UTF-8 payload bytes
     * @param nowSeconds current epoch seconds for replay protection
     * @param toleranceSeconds allowed timestamp skew in seconds ({@code 0..86400})
     * @return structured verification result
     */
    public static VerificationResult verifyHeaders(
            String primarySecret,
            String secondarySecret,
            Map<String, String> headers,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        return verifyHeaders(primarySecret, secondarySecret, headers, rawBody, nowSeconds, toleranceSeconds, MAX_PAYLOAD_BYTES);
    }

    /**
     * Verifies a webhook from an HTTP single-value header map with strict alias rejection and byte cap.
     *
     * @param primarySecret primary signing secret
     * @param secondarySecret optional secondary signing secret
     * @param headers single-value HTTP header map
     * @param rawBody exact raw UTF-8 payload bytes
     * @param nowSeconds current epoch seconds for replay protection
     * @param toleranceSeconds allowed timestamp skew in seconds ({@code 0..86400})
     * @param maxPayloadBytes maximum accepted payload size in bytes ({@code 1..1048576})
     * @return structured verification result
     */
    public static VerificationResult verifyHeaders(
            String primarySecret,
            String secondarySecret,
            Map<String, String> headers,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds,
            int maxPayloadBytes
    ) {
        HeaderExtraction extracted = extractFromSingleValueHeaders(headers);
        if (extracted.failureReason() != null) {
            return VerificationResult.fail(extracted.failureReason(), extracted.failureMessage(), null);
        }
        return verify(
                primarySecret,
                secondarySecret,
                extracted.signatureHeader(),
                rawBody,
                nowSeconds,
                toleranceSeconds,
                maxPayloadBytes
        );
    }

    /**
     * Verifies a webhook from a multi-value HTTP header map with strict alias rejection and byte cap.
     *
     * @param primarySecret primary signing secret
     * @param secondarySecret optional secondary signing secret
     * @param headers multi-value HTTP header map
     * @param rawBody exact raw UTF-8 payload bytes
     * @param nowSeconds current epoch seconds for replay protection
     * @param toleranceSeconds allowed timestamp skew in seconds ({@code 0..86400})
     * @param maxPayloadBytes maximum accepted payload size in bytes ({@code 1..1048576})
     * @return structured verification result
     */
    public static VerificationResult verifyMultiHeaders(
            String primarySecret,
            String secondarySecret,
            Map<String, List<String>> headers,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds,
            int maxPayloadBytes
    ) {
        HeaderExtraction extracted = extractFromMultiValueHeaders(headers);
        if (extracted.failureReason() != null) {
            return VerificationResult.fail(extracted.failureReason(), extracted.failureMessage(), null);
        }
        return verify(
                primarySecret,
                secondarySecret,
                extracted.signatureHeader(),
                rawBody,
                nowSeconds,
                toleranceSeconds,
                maxPayloadBytes
        );
    }

    /**
     * Verifies a webhook against candidate {@code whsec_*} secrets in constant time across ALL pairs.
     *
     * @param secrets non-empty list of candidate signing secrets
     * @param signatureHeader {@code X-Webhook-Signature} header value
     * @param rawBody exact raw UTF-8 payload bytes
     * @param nowSeconds current epoch seconds for replay protection
     * @param toleranceSeconds allowed timestamp skew in seconds ({@code 0..86400})
     * @return structured verification result
     */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        return verify(secrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds, MAX_PAYLOAD_BYTES);
    }

    /**
     * Verifies a webhook against candidate {@code whsec_*} secrets with an explicit max payload byte cap.
     *
     * @param secrets non-empty list of candidate signing secrets
     * @param signatureHeader {@code X-Webhook-Signature} header value
     * @param rawBody exact raw UTF-8 payload bytes
     * @param nowSeconds current epoch seconds for replay protection
     * @param toleranceSeconds allowed timestamp skew in seconds ({@code 0..86400})
     * @param maxPayloadBytes maximum accepted payload size in bytes ({@code 1..1048576})
     * @return structured verification result
     */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds,
            int maxPayloadBytes
    ) {
        // Step 1: Validate payload ceiling BEFORE secret evaluation (zero 413-vs-401 oracle).
        if (rawBody == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload bytes must not be null.",
                    null
            );
        }
        if (maxPayloadBytes <= 0) {
            throw new IllegalArgumentException("maxPayloadBytes must be positive.");
        }
        int effectiveLimit = Math.min(maxPayloadBytes, MAX_PAYLOAD_BYTES);
        if (rawBody.length > effectiveLimit) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size (" + effectiveLimit + " bytes).",
                    null
            );
        }

        // Step 2: Validate clock and replay tolerance (0..86400s) BEFORE secret evaluation.
        if (nowSeconds == null || nowSeconds <= 0L || nowSeconds > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            return VerificationResult.fail(
                    FailureReason.INVALID_CLOCK,
                    "Current epoch timestamp must be a positive 1..12-digit Unix timestamp.",
                    null
            );
        }
        if (toleranceSeconds == null
                || toleranceSeconds < PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS
                || toleranceSeconds > PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS) {
            return VerificationResult.fail(
                    FailureReason.INVALID_TOLERANCE,
                    "Webhook tolerance must be between "
                            + PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS + " and "
                            + PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS + " seconds.",
                    null
            );
        }

        // Step 3: Parse X-Webhook-Signature header BEFORE secret evaluation.
        ParsedHeader parsed = parseHeader(signatureHeader);
        if (parsed == null) {
            return VerificationResult.fail(
                    FailureReason.MALFORMED_HEADER,
                    "Header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER
                            + " must contain one positive t=<unix> timestamp and 1..16 v1=<64-lower-hex> signatures.",
                    null
            );
        }

        // Step 4: Validate replay skew BEFORE secret evaluation.
        if (isOutsideTolerance(nowSeconds, parsed.timestamp(), toleranceSeconds)) {
            return VerificationResult.fail(
                    FailureReason.TIMESTAMP_SKEW,
                    "Webhook timestamp " + parsed.timestamp()
                            + " is outside the allowed tolerance window (" + toleranceSeconds + "s).",
                    parsed.timestamp()
            );
        }

        // Step 5: Validate candidate secrets AFTER body/header/skew checks; run constant-work dummy HMAC on failure.
        List<byte[]> digests = parsed.validDigests();
        if (secrets == null || secrets.isEmpty()) {
            runConstantWorkDummyHmac(parsed.timestamp(), rawBody, digests);
            return VerificationResult.fail(
                    FailureReason.INVALID_SECRET,
                    "At least one valid Paymos webhook signing secret is required.",
                    parsed.timestamp()
            );
        }
        if (secrets.size() > MAX_SECRETS) {
            runConstantWorkDummyHmac(parsed.timestamp(), rawBody, digests);
            return VerificationResult.fail(
                    FailureReason.TOO_MANY_SECRETS,
                    "Too many webhook signing secrets configured (maximum " + MAX_SECRETS + ").",
                    parsed.timestamp()
            );
        }
        List<byte[]> secretBytesList = new ArrayList<>(secrets.size());
        for (String s : secrets) {
            if (!isValidSecret(s)) {
                runConstantWorkDummyHmac(parsed.timestamp(), rawBody, digests);
                return VerificationResult.fail(
                        FailureReason.INVALID_SECRET,
                        "Every configured webhook signing secret must be a valid Paymos signing secret without whitespace or control characters.",
                        parsed.timestamp()
                );
            }
            secretBytesList.add(s.getBytes(StandardCharsets.UTF_8));
        }

        // Step 6: Evaluate EVERY (secret, v1) pair with constant-time MessageDigest.isEqual and no short-circuiting.
        boolean anyMatched = false;
        int matchedSecretIndex = -1;
        int matchedSignatureIndex = -1;
        for (int sIdx = 0; sIdx < secretBytesList.size(); sIdx++) {
            byte[] expected = computeHmac(secretBytesList.get(sIdx), parsed.timestamp(), rawBody);
            for (int vIdx = 0; vIdx < digests.size(); vIdx++) {
                boolean equal = MessageDigest.isEqual(digests.get(vIdx), expected);
                boolean firstMatch = equal & (matchedSecretIndex < 0);
                anyMatched |= equal;
                if (firstMatch) {
                    matchedSecretIndex = sIdx;
                    matchedSignatureIndex = vIdx;
                }
            }
        }

        if (!anyMatched) {
            return VerificationResult.fail(
                    FailureReason.SIGNATURE_MISMATCH,
                    "None of the v1 signatures in " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER
                            + " matched the exact raw payload.",
                    parsed.timestamp()
            );
        }

        ParsedEvent event = tryParseEnvelope(rawBody);
        String msg = "Signature valid (t=" + parsed.timestamp()
                + ", matched secret #" + (matchedSecretIndex + 1)
                + ", v1 #" + (matchedSignatureIndex + 1) + ").";
        return VerificationResult.ok(parsed.timestamp(), matchedSecretIndex, matchedSignatureIndex, event, msg);
    }

    /**
     * Validates Paymos domain invariants on a parsed webhook event envelope.
     *
     * @param event parsed webhook event envelope
     * @return structured domain-invariant validation result
     */
    public static DomainCheckResult validateDomainInvariants(ParsedEvent event) {
        if (event == null || event.data() == null) {
            return DomainCheckResult.fail("invalid_webhook_payload", "Webhook event envelope is missing.");
        }
        PaymosCatalog.WebhookEventType type = PaymosCatalog.WebhookEventType.fromWireValue(event.eventType());
        if (type == null) {
            return DomainCheckResult.fail(
                    "unsupported_event_type",
                    "Webhook event_type is not one of the 18 canonical Paymos webhook events."
            );
        }

        Map<String, Object> data = event.data();
        if (data.containsKey("is_test") && !(data.get("is_test") instanceof Boolean)) {
            return DomainCheckResult.fail("invalid_webhook_payload", "Field data.is_test must be a boolean.");
        }

        String rawStatus = null;
        if (data.containsKey("status") && data.get("status") != null) {
            Object statusObj = data.get("status");
            if (!(statusObj instanceof String s)) {
                return DomainCheckResult.fail("invalid_webhook_payload", "Field data.status must be a string.");
            }
            if (!isSafeStatusToken(s)) {
                return DomainCheckResult.fail(
                        "invalid_webhook_payload",
                        "Field data.status must be a safe ASCII status token (1..64 characters)."
                );
            }
            rawStatus = s;
        }

        // Validate data.completed_at when present and non-null
        if (data.containsKey("completed_at") && data.get("completed_at") != null) {
            Long completedAt = PaymosJson.getLong(data, "completed_at");
            if (completedAt == null || completedAt <= 0L || completedAt > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
                return DomainCheckResult.fail(
                        "invalid_webhook_payload",
                        "Field data.completed_at must be a positive Unix timestamp integer."
                );
            }
        }

        // Validate data.paid_late_at on EVERY event when present and non-null
        if (data.containsKey("paid_late_at") && data.get("paid_late_at") != null) {
            Long paidLateAt = PaymosJson.getLong(data, "paid_late_at");
            if (!"invoice".equals(type.category()) || !PaymosCatalog.isValidPaidLateState(rawStatus, paidLateAt)) {
                return DomainCheckResult.fail(
                        "invalid_paid_late_state",
                        "Field data.paid_late_at must be a positive Unix timestamp and is permitted only on expired or underpaid invoices."
                );
            }
        }

        for (String idField : new String[]{"invoice_id", "withdrawal_id", "refund_id", "payment_channel_id", "channel_id", "id"}) {
            if (!data.containsKey(idField) || data.get(idField) == null) {
                continue;
            }
            Object rawIdObj = data.get(idField);
            if (!(rawIdObj instanceof String rawIdStr)) {
                return DomainCheckResult.fail("invalid_webhook_payload", "Field data." + idField + " must be a string.");
            }
            try {
                String validated = PaymosCheckoutUrl.validateSafeIdentifier(rawIdStr, idField);
                if (!validated.equals(rawIdStr)) {
                    return DomainCheckResult.fail(
                            "invalid_webhook_payload",
                            "Field data." + idField + " must not have leading or trailing whitespace."
                    );
                }
            } catch (IllegalArgumentException ex) {
                return DomainCheckResult.fail(
                        "invalid_webhook_payload",
                        "Field data." + idField + " is not a valid bounded resource identifier."
                );
            }
        }

        // Reject JSON number / non-string financial fields across data, data.order, data.payment,
        // data.payment.transfers[], data.refund, and data.networks[].tokens[]
        DomainCheckResult dataFinanceErr = validateFinancialFieldsAreStrings(data, "data");
        if (dataFinanceErr != null) {
            return dataFinanceErr;
        }
        DomainCheckResult dataFeeErr = validateNumericFeePercentages(data, "data");
        if (dataFeeErr != null) {
            return dataFeeErr;
        }

        // Collect single-resource network/chain_id across data, data.order, and data.payment
        List<String> presentNetworks = new ArrayList<>(3);
        List<Long> presentChainIds = new ArrayList<>(3);

        DomainCheckResult dataNetErr = collectStrictNetworkAndChainId(data, "data", presentNetworks, presentChainIds);
        if (dataNetErr != null) {
            return dataNetErr;
        }

        if (data.containsKey("order") && data.get("order") != null) {
            Map<String, Object> order = PaymosJson.getObject(data, "order");
            if (order == null) {
                return DomainCheckResult.fail("invalid_webhook_payload", "Field data.order must be a JSON object.");
            }
            DomainCheckResult orderFinanceErr = validateFinancialFieldsAreStrings(order, "data.order");
            if (orderFinanceErr != null) {
                return orderFinanceErr;
            }
            DomainCheckResult orderCurrencyErr = validateCurrencyField(order, "data.order.currency", false);
            if (orderCurrencyErr != null) {
                return orderCurrencyErr;
            }
            DomainCheckResult orderNetErr = collectStrictNetworkAndChainId(
                    order, "data.order", presentNetworks, presentChainIds);
            if (orderNetErr != null) {
                return orderNetErr;
            }
            if (order.containsKey("products") && order.get("products") != null) {
                List<Object> products = PaymosJson.getArray(order, "products");
                if (products == null) {
                    return DomainCheckResult.fail(
                            "invalid_webhook_payload",
                            "Field data.order.products must be a JSON array."
                    );
                }
                for (int idx = 0; idx < products.size(); idx++) {
                    Object elem = products.get(idx);
                    if (!(elem instanceof Map<?, ?> rawProd)) {
                        return DomainCheckResult.fail(
                                "invalid_webhook_payload",
                                "Each entry in data.order.products must be a JSON object."
                        );
                    }
                    @SuppressWarnings("unchecked")
                    Map<String, Object> prodMap = (Map<String, Object>) rawProd;
                    DomainCheckResult prodFinErr = validateFinancialFieldsAreStrings(
                            prodMap, "data.order.products[" + idx + "]");
                    if (prodFinErr != null) {
                        return prodFinErr;
                    }
                }
            }
        }

        if (data.containsKey("payment") && data.get("payment") != null) {
            Object rawPayment = data.get("payment");
            if (!(rawPayment instanceof Map<?, ?>)) {
                return DomainCheckResult.fail("invalid_webhook_payload", "Field data.payment must be a JSON object.");
            }
            Map<String, Object> payment = PaymosJson.getObject(data, "payment");
            DomainCheckResult paymentFinanceErr = validateFinancialFieldsAreStrings(payment, "data.payment");
            if (paymentFinanceErr != null) {
                return paymentFinanceErr;
            }
            DomainCheckResult paymentFeeErr = validateNumericFeePercentages(payment, "data.payment");
            if (paymentFeeErr != null) {
                return paymentFeeErr;
            }
            DomainCheckResult paymentCurrencyErr = validateCurrencyField(payment, "data.payment.currency", true);
            if (paymentCurrencyErr != null) {
                return paymentCurrencyErr;
            }
            DomainCheckResult payNetErr = collectStrictNetworkAndChainId(
                    payment, "data.payment", presentNetworks, presentChainIds);
            if (payNetErr != null) {
                return payNetErr;
            }
            if (payment.containsKey("transfers") && payment.get("transfers") != null) {
                List<Object> transfers = PaymosJson.getArray(payment, "transfers");
                if (transfers == null) {
                    return DomainCheckResult.fail(
                            "invalid_webhook_payload",
                            "Field data.payment.transfers must be a JSON array."
                    );
                }
                for (int idx = 0; idx < transfers.size(); idx++) {
                    Object elem = transfers.get(idx);
                    if (elem == null) {
                        continue;
                    }
                    if (!(elem instanceof Map<?, ?> rawTransfer)) {
                        return DomainCheckResult.fail(
                                "invalid_webhook_payload",
                                "Each entry in data.payment.transfers must be a JSON object."
                        );
                    }
                    @SuppressWarnings("unchecked")
                    Map<String, Object> transferMap = (Map<String, Object>) rawTransfer;
                    DomainCheckResult transferFinanceErr = validateFinancialFieldsAreStrings(
                            transferMap, "data.payment.transfers[" + idx + "]");
                    if (transferFinanceErr != null) {
                        return transferFinanceErr;
                    }
                }
            }
        }

        if (data.containsKey("refund") && data.get("refund") != null) {
            Map<String, Object> refund = PaymosJson.getObject(data, "refund");
            if (refund == null) {
                return DomainCheckResult.fail("invalid_webhook_payload", "Field data.refund must be a JSON object.");
            }
            DomainCheckResult refundFinanceErr = validateFinancialFieldsAreStrings(refund, "data.refund");
            if (refundFinanceErr != null) {
                return refundFinanceErr;
            }
        }

        // Validate Payment Channel data.networks[] & tokens[].minimum_deposit when present
        boolean isInvoiceCategory = "invoice".equals(type.category());
        if (data.containsKey("networks") && data.get("networks") != null) {
            DomainCheckResult networksErr = validateNetworksArray(data, isInvoiceCategory);
            if (networksErr != null) {
                return networksErr;
            }
        }

        // Validate data.currency when present
        DomainCheckResult dataCurrencyErr = validateCurrencyField(data, "data.currency", !isInvoiceCategory);
        if (dataCurrencyErr != null) {
            return dataCurrencyErr;
        }

        // Enforce network membership rules BEFORE cross-object consistency so invalid/deposit-only errors keep exact codes
        DomainCheckResult categoryNetworkErr = validateNetworksForCategory(
                isInvoiceCategory, presentNetworks, presentChainIds);
        if (categoryNetworkErr != null) {
            return categoryNetworkErr;
        }

        // Enforce cross-object network & chain_id consistency across data, data.order, and data.payment
        DomainCheckResult consistencyErr = validateCrossObjectNetworkConsistency(presentNetworks, presentChainIds);
        if (consistencyErr != null) {
            return consistencyErr;
        }

        if (isInvoiceCategory) {
            if (type == PaymosCatalog.WebhookEventType.INVOICE_PAID_LATE) {
                Long paidLateAt = PaymosJson.getLong(data, "paid_late_at");
                if (!PaymosCatalog.isValidPaidLateState(rawStatus, paidLateAt)) {
                    return DomainCheckResult.fail(
                            "invalid_paid_late_state",
                            "invoice.paid_late must preserve terminal status 'expired' or 'underpaid' with a valid paid_late_at timestamp."
                    );
                }
            } else if (rawStatus != null && PaymosCatalog.InvoiceStatus.fromWireValue(rawStatus) == null) {
                return DomainCheckResult.fail(
                        "invalid_invoice_status",
                        "Invoice webhook status is not one of the 9 canonical Paymos wire statuses."
                );
            }
        }

        // Enforce Hosted Checkout URL allowlist across ALL event categories (bound to invoice_id on invoices,
        // and rejected if non-null on non-invoice events).
        String invoiceId = PaymosJson.getString(data, "invoice_id");
        for (String urlField : new String[]{"hosted_checkout_url", "payment_url", "checkout_url"}) {
            if (!data.containsKey(urlField) || data.get(urlField) == null) {
                continue;
            }
            if (!isInvoiceCategory) {
                return DomainCheckResult.fail(
                        "invalid_checkout_url",
                        "Hosted Checkout URL fields are only permitted on invoice webhook events."
                );
            }
            Object rawUrlObj = data.get(urlField);
            if (!(rawUrlObj instanceof String urlStr)) {
                return DomainCheckResult.fail(
                        "invalid_checkout_url",
                        "Hosted Checkout URL field must be a canonical string."
                );
            }
            if (invoiceId == null || invoiceId.isBlank()) {
                return DomainCheckResult.fail(
                        "invalid_checkout_url",
                        "Hosted Checkout URL requires a matching invoice_id."
                );
            }
            try {
                PaymosCheckoutUrl.validateBoundToInvoice(urlStr, invoiceId);
            } catch (IllegalArgumentException ex) {
                return DomainCheckResult.fail(
                        "invalid_checkout_url",
                        "Hosted Checkout URL is not allowlisted or does not match invoice_id."
                );
            }
        }

        return DomainCheckResult.ok();
    }

    private static DomainCheckResult validateNetworksForCategory(
            boolean isInvoiceCategory,
            List<String> networks,
            List<Long> chainIds
    ) {
        if (isInvoiceCategory) {
            for (String rawNetwork : networks) {
                if (!PaymosCatalog.isInvoiceDepositNetwork(rawNetwork)) {
                    return DomainCheckResult.fail(
                            "unsupported_network",
                            "Invoice webhook network is not one of the 13 supported Paymos deposit networks."
                    );
                }
            }
            return null;
        }
        for (String rawNetwork : networks) {
            if (PaymosCatalog.isDepositOnlyNetwork(rawNetwork)) {
                return DomainCheckResult.fail(
                        "deposit_only_network",
                        "Deposit-only networks (NEAR, SUI) are not permitted on withdrawal or Payment Channel events."
                );
            }
            if (!PaymosCatalog.isWithdrawalNetwork(rawNetwork)) {
                return DomainCheckResult.fail(
                        "unsupported_network",
                        "Network is not one of the 11 supported Paymos withdrawal and Payment Channel networks."
                );
            }
        }
        for (Long chainId : chainIds) {
            if (PaymosCatalog.isDepositOnlyChainId(chainId)) {
                return DomainCheckResult.fail(
                        "deposit_only_network",
                        "Deposit-only chain IDs (-15 NEAR, -21 SUI) are not permitted on withdrawal or Payment Channel events."
                );
            }
        }
        return null;
    }

    private static DomainCheckResult validateCrossObjectNetworkConsistency(
            List<String> presentNetworks,
            List<Long> presentChainIds
    ) {
        String canonicalNetwork = null;
        for (String net : presentNetworks) {
            String norm = net.trim().toUpperCase(Locale.ROOT);
            if (canonicalNetwork == null) {
                canonicalNetwork = norm;
            } else if (!canonicalNetwork.equals(norm)) {
                return DomainCheckResult.fail(
                        "network_mismatch",
                        "Conflicting network values across webhook payload objects."
                );
            }
        }
        Long seenChainId = null;
        for (Long chainId : presentChainIds) {
            if (seenChainId != null && !seenChainId.equals(chainId)) {
                return DomainCheckResult.fail(
                        "invalid_chain_id",
                        "Conflicting chain_id values across webhook payload objects."
                );
            }
            seenChainId = chainId;
            String chainNet = PaymosCatalog.networkForChainId(chainId);
            if (canonicalNetwork != null && !canonicalNetwork.equals(chainNet)) {
                return DomainCheckResult.fail(
                        "invalid_chain_id",
                        "Webhook chain_id conflicts with payload network."
                );
            }
            if (canonicalNetwork == null) {
                canonicalNetwork = chainNet;
            }
        }
        return null;
    }

    private static DomainCheckResult validateNetworksArray(
            Map<String, Object> data,
            boolean isInvoiceCategory
    ) {
        List<Object> rawNetworks = PaymosJson.getArray(data, "networks");
        if (rawNetworks == null) {
            return DomainCheckResult.fail("invalid_webhook_payload", "Field data.networks must be a JSON array.");
        }
        for (int i = 0; i < rawNetworks.size(); i++) {
            Object elem = rawNetworks.get(i);
            if (!(elem instanceof Map<?, ?> rawNetMap)) {
                return DomainCheckResult.fail(
                        "invalid_webhook_payload",
                        "Each entry in data.networks must be a JSON object."
                );
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> netObj = (Map<String, Object>) rawNetMap;
            String netPrefix = "data.networks[" + i + "]";

            List<String> rowNets = new ArrayList<>(1);
            List<Long> rowChains = new ArrayList<>(1);
            DomainCheckResult netErr = collectStrictNetworkAndChainId(netObj, netPrefix, rowNets, rowChains);
            if (netErr != null) {
                return netErr;
            }
            DomainCheckResult catErr = validateNetworksForCategory(isInvoiceCategory, rowNets, rowChains);
            if (catErr != null) {
                return catErr;
            }
            if (netObj.containsKey("status") && netObj.get("status") != null) {
                Object statusObj = netObj.get("status");
                if (!(statusObj instanceof String s) || !isSafeStatusToken(s)) {
                    return DomainCheckResult.fail(
                            "invalid_webhook_payload",
                            "Field " + netPrefix + ".status must be a safe ASCII status token."
                    );
                }
            }
            // Note: address may be omitted or null on "provisioning" rows
            if (netObj.containsKey("address") && netObj.get("address") != null) {
                Object addrObj = netObj.get("address");
                if (!(addrObj instanceof String addr)
                        || PaymosRedactor.containsControlChar(addr)
                        || PaymosRedactor.containsUnpairedSurrogate(addr)) {
                    return DomainCheckResult.fail(
                            "invalid_webhook_payload",
                            "Field " + netPrefix + ".address must be a clean string or null."
                    );
                }
            }
            if (netObj.containsKey("tokens") && netObj.get("tokens") != null) {
                List<Object> tokens = PaymosJson.getArray(netObj, "tokens");
                if (tokens == null) {
                    return DomainCheckResult.fail(
                            "invalid_webhook_payload",
                            "Field " + netPrefix + ".tokens must be a JSON array."
                    );
                }
                for (int j = 0; j < tokens.size(); j++) {
                    Object tokElem = tokens.get(j);
                    if (!(tokElem instanceof Map<?, ?> rawTokMap)) {
                        return DomainCheckResult.fail(
                                "invalid_webhook_payload",
                                "Each entry in " + netPrefix + ".tokens must be a JSON object."
                        );
                    }
                    @SuppressWarnings("unchecked")
                    Map<String, Object> tokObj = (Map<String, Object>) rawTokMap;
                    String tokPrefix = netPrefix + ".tokens[" + j + "]";
                    if (tokObj.containsKey("symbol") && tokObj.get("symbol") != null) {
                        Object symObj = tokObj.get("symbol");
                        if (!(symObj instanceof String sym) || !PaymosCatalog.isCryptoAsset(sym)) {
                            return DomainCheckResult.fail(
                                    "unsupported_currency",
                                    "Field " + tokPrefix + ".symbol must be a supported Paymos crypto asset."
                            );
                        }
                    }
                    // minimum_deposit may be omitted or null on "provisioning" rows; when non-null must be canonical decimal string
                    DomainCheckResult tokFinErr = validateFinancialFieldsAreStrings(tokObj, tokPrefix);
                    if (tokFinErr != null) {
                        return tokFinErr;
                    }
                }
            }
        }
        return null;
    }

    private static DomainCheckResult validateFinancialFieldsAreStrings(Map<String, Object> obj, String prefix) {
        for (String field : new String[]{
                "amount", "expected", "gross", "net", "fee", "received",
                "fee_amount", "net_amount", "paid", "remaining", "exchange_rate",
                "minimum_deposit", "unit_amount", "total_amount", "price"
        }) {
            if (!obj.containsKey(field) || obj.get(field) == null) {
                continue;
            }
            Object raw = obj.get(field);
            if (!(raw instanceof String s)
                    || !PaymosCatalog.isValidDecimalAmountString(s)) {
                return DomainCheckResult.fail(
                        "invalid_financial_field",
                        "Financial field " + prefix + "." + field
                                + " must be a canonical non-negative decimal string, never a JSON number."
                );
            }
        }
        return null;
    }

    private static DomainCheckResult validateNumericFeePercentages(Map<String, Object> obj, String prefix) {
        if (obj.containsKey("applied_fee_percent") && obj.get("applied_fee_percent") != null) {
            BigDecimal feePct = PaymosJson.getDecimalNumber(obj, "applied_fee_percent");
            if (feePct == null || feePct.compareTo(BigDecimal.ZERO) < 0 || feePct.compareTo(HUNDRED) > 0) {
                return DomainCheckResult.fail(
                        "invalid_fee_percent",
                        "Field " + prefix + ".applied_fee_percent must be a JSON number between 0 and 100."
                );
            }
        }
        if (obj.containsKey("customer_fee_percent") && obj.get("customer_fee_percent") != null) {
            Long custPct = PaymosJson.getLong(obj, "customer_fee_percent");
            if (custPct == null || custPct < 0L || custPct > 100L) {
                return DomainCheckResult.fail(
                        "invalid_fee_percent",
                        "Field " + prefix + ".customer_fee_percent must be an integer between 0 and 100."
                );
            }
        }
        return null;
    }

    private static DomainCheckResult validateCurrencyField(
            Map<String, Object> obj,
            String fieldPath,
            boolean cryptoOnly
    ) {
        if (!obj.containsKey("currency") || obj.get("currency") == null) {
            return null;
        }
        Object raw = obj.get("currency");
        if (!(raw instanceof String s)
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsUnpairedSurrogate(s)
                || s.isBlank()) {
            return DomainCheckResult.fail(
                    "unsupported_currency",
                    "Field " + fieldPath + " must be a non-empty canonical currency code string."
            );
        }
        boolean supported = cryptoOnly
                ? PaymosCatalog.isCryptoAsset(s)
                : PaymosCatalog.isSupportedInvoiceCurrency(s);
        if (!supported) {
            return DomainCheckResult.fail(
                    "unsupported_currency",
                    "Field " + fieldPath + " is not a supported Paymos currency."
            );
        }
        return null;
    }

    private static DomainCheckResult collectStrictNetworkAndChainId(
            Map<String, Object> obj,
            String prefix,
            List<String> outNetworks,
            List<Long> outChainIds
    ) {
        String localNetwork = null;
        if (obj.containsKey("network") && obj.get("network") != null) {
            Object raw = obj.get("network");
            if (!(raw instanceof String s)
                    || PaymosRedactor.containsControlChar(s)
                    || PaymosRedactor.containsUnpairedSurrogate(s)
                    || s.isBlank()) {
                return DomainCheckResult.fail(
                        "unsupported_network",
                        "Field " + prefix + ".network must be a non-empty canonical network string."
                );
            }
            localNetwork = s;
            outNetworks.add(s);
        }

        if (obj.containsKey("chain_id") && obj.get("chain_id") != null) {
            Long chainId = PaymosJson.getLong(obj, "chain_id");
            if (chainId == null || !PaymosCatalog.isKnownChainId(chainId)) {
                return DomainCheckResult.fail(
                        "invalid_chain_id",
                        "Field " + prefix + ".chain_id must be a known signed Paymos chain ID."
                );
            }
            if (localNetwork != null && !PaymosCatalog.chainIdMatchesNetwork(chainId, localNetwork)) {
                return DomainCheckResult.fail(
                        "invalid_chain_id",
                        "Field " + prefix + ".chain_id does not match " + prefix + ".network."
                );
            }
            outChainIds.add(chainId);
        }
        return null;
    }

    static boolean isSafeStatusToken(String status) {
        if (status == null || status.isEmpty() || status.length() > 64) {
            return false;
        }
        if (PaymosRedactor.containsControlChar(status) || PaymosRedactor.containsUnpairedSurrogate(status)) {
            return false;
        }
        for (int i = 0; i < status.length(); i++) {
            char c = status.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '_' || c == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /**
     * Generates a valid {@code X-Webhook-Signature} header ({@code t={unix},v1={64-lower-hex}}) for tests.
     *
     * @param secret valid {@code whsec_*} signing secret
     * @param rawBody exact raw UTF-8 body bytes
     * @param timestampSeconds positive Unix epoch seconds
     * @return canonical {@code X-Webhook-Signature} header value
     */
    public static String generateHeader(String secret, byte[] rawBody, long timestampSeconds) {
        if (!isValidSecret(secret)) {
            throw new IllegalArgumentException(
                    "Webhook signing secret must be valid without whitespace, control characters, or unpaired surrogates.");
        }
        PaymosSigner.validateTimestamp(timestampSeconds);
        if (rawBody == null) {
            throw new IllegalArgumentException("Webhook raw payload must not be null.");
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        byte[] digest = computeHmac(secret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody);
        return "t=" + timestampSeconds + ",v1=" + LOWER_HEX.formatHex(digest);
    }

    /**
     * Generates a dual-{@code v1=} rotation header signed with both primary and secondary {@code whsec_*} secrets.
     *
     * @param primarySecret valid primary {@code whsec_*} signing secret
     * @param secondarySecret valid secondary {@code whsec_*} signing secret
     * @param rawBody exact raw UTF-8 body bytes
     * @param timestampSeconds positive Unix epoch seconds
     * @return canonical multi-{@code v1=} {@code X-Webhook-Signature} header value
     */
    public static String generateRotatedHeader(
            String primarySecret,
            String secondarySecret,
            byte[] rawBody,
            long timestampSeconds
    ) {
        if (!isValidSecret(primarySecret) || !isValidSecret(secondarySecret)) {
            throw new IllegalArgumentException(
                    "Both primary and secondary webhook secrets must be valid without whitespace or control characters.");
        }
        PaymosSigner.validateTimestamp(timestampSeconds);
        if (rawBody == null) {
            throw new IllegalArgumentException("Webhook raw payload must not be null.");
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        String first = LOWER_HEX.formatHex(
                computeHmac(primarySecret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody));
        String second = LOWER_HEX.formatHex(
                computeHmac(secondarySecret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody));
        return "t=" + timestampSeconds + ",v1=" + first + ",v1=" + second;
    }

    /**
     * Returns {@code true} if {@code secret} is a valid lowercase {@code whsec_*} secret.
     *
     * @param secret candidate webhook signing secret
     * @return {@code true} when valid
     */
    public static boolean isValidSecret(String secret) {
        return secret != null
                && secret.startsWith(WEBHOOK_SECRET_PREFIX)
                && secret.length() > WEBHOOK_SECRET_PREFIX.length()
                && secret.length() <= MAX_SECRET_LENGTH
                && !PaymosRedactor.containsWhitespaceOrControl(secret)
                && !PaymosRedactor.containsUnpairedSurrogate(secret)
                && PaymosCheckoutUrl.isPrintableAsciiOnly(secret);
    }

    static HeaderExtraction extractFromSingleValueHeaders(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return new HeaderExtraction(
                    null,
                    true,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        String foundValue = null;
        int matchCount = 0;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String rawName = entry.getKey();
            if (!isValidRfc9110HeaderName(rawName)) {
                return new HeaderExtraction(
                        null, false, FailureReason.MALFORMED_HEADER, "Header map contains an invalid header name.");
            }
            String lower = rawName.toLowerCase(Locale.ROOT);
            if (isForbiddenSignatureAlias(lower)) {
                return new HeaderExtraction(
                        null,
                        false,
                        FailureReason.FORBIDDEN_HEADER_ALIAS,
                        "Non-canonical webhook signature header alias rejected; only "
                                + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is permitted."
                );
            }
            if ("x-webhook-signature".equals(lower)) {
                matchCount++;
                foundValue = entry.getValue();
            }
        }
        if (matchCount == 0) {
            return new HeaderExtraction(
                    null,
                    true,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        if (matchCount > 1) {
            return new HeaderExtraction(
                    null,
                    false,
                    FailureReason.MALFORMED_HEADER,
                    "Duplicate " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " headers are not permitted."
            );
        }
        return new HeaderExtraction(foundValue, false, null, null);
    }

    private static HeaderExtraction extractFromMultiValueHeaders(Map<String, List<String>> headers) {
        if (headers == null || headers.isEmpty()) {
            return new HeaderExtraction(
                    null,
                    true,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        String foundValue = null;
        int totalValues = 0;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            String rawName = entry.getKey();
            if (!isValidRfc9110HeaderName(rawName)) {
                return new HeaderExtraction(
                        null, false, FailureReason.MALFORMED_HEADER, "Header map contains an invalid header name.");
            }
            String lower = rawName.toLowerCase(Locale.ROOT);
            if (isForbiddenSignatureAlias(lower)) {
                return new HeaderExtraction(
                        null,
                        false,
                        FailureReason.FORBIDDEN_HEADER_ALIAS,
                        "Non-canonical webhook signature header alias rejected; only "
                                + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is permitted."
                );
            }
            if ("x-webhook-signature".equals(lower)) {
                List<String> values = entry.getValue();
                if (values == null || values.isEmpty()) {
                    return new HeaderExtraction(
                            null,
                            false,
                            FailureReason.MALFORMED_HEADER,
                            "Header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " must contain exactly one value."
                    );
                }
                totalValues += values.size();
                if (values.size() == 1) {
                    foundValue = values.get(0);
                }
            }
        }
        if (totalValues == 0) {
            return new HeaderExtraction(
                    null,
                    true,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        if (totalValues > 1) {
            return new HeaderExtraction(
                    null,
                    false,
                    FailureReason.MALFORMED_HEADER,
                    "Multiple " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " values are not permitted."
            );
        }
        return new HeaderExtraction(foundValue, false, null, null);
    }

    private static boolean isValidRfc9110HeaderName(String name) {
        if (name == null || name.isEmpty() || name.length() > 256) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean validTchar = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '!' || c == '#' || c == '$' || c == '%' || c == '&'
                    || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.'
                    || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
            if (!validTchar) {
                return false;
            }
        }
        return true;
    }

    /**
     * Inspects raw HTTP servlet headers before buffering the request body: validates RFC 9110 header
     * names/values, rejects forbidden signature header aliases and duplicate {@code X-Webhook-Signature}
     * headers, checks {@code Content-Length} against {@code maxBodyBytes} and {@code Transfer-Encoding}
     * conflicts, rejects non-identity {@code Content-Encoding}, and optionally enforces
     * {@code application/json} {@code Content-Type}.
     *
     * @param rawHeaders ordered list of raw {@code (name, value)} HTTP headers
     * @param maxBodyBytes configured maximum payload size in bytes ({@code 1..1048576})
     * @param strictJsonContentType {@code true} to require an {@code application/json} media type
     * @return structured pre-body {@link HttpHeaderInspection}
     */
    public static HttpHeaderInspection inspectHttpHeaders(
            List<Map.Entry<String, String>> rawHeaders,
            int maxBodyBytes,
            boolean strictJsonContentType
    ) {
        if (maxBodyBytes < 1 || maxBodyBytes > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "maxBodyBytes must be between 1 and " + MAX_PAYLOAD_BYTES + ".");
        }
        if (rawHeaders == null || rawHeaders.isEmpty()) {
            if (strictJsonContentType) {
                return HttpHeaderInspection.fail(
                        FailureReason.UNSUPPORTED_MEDIA_TYPE,
                        "Webhook endpoint requires Content-Type: application/json."
                );
            }
            return HttpHeaderInspection.fail(
                    FailureReason.MISSING_SIGNATURE,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }

        String signatureValue = null;
        int signatureCount = 0;
        Long contentLength = null;
        int contentLengthCount = 0;
        int transferEncodingCount = 0;
        String contentTypeValue = null;
        int contentTypeCount = 0;

        for (Map.Entry<String, String> entry : rawHeaders) {
            if (entry == null) {
                continue;
            }
            String rawName = entry.getKey();
            String rawVal = entry.getValue();
            if (!isValidRfc9110HeaderName(rawName)) {
                return HttpHeaderInspection.fail(
                        FailureReason.MALFORMED_HEADER,
                        "HTTP request contains an invalid header name."
                );
            }
            if (rawVal != null && hasForbiddenHeaderValueControl(rawVal)) {
                return HttpHeaderInspection.fail(
                        FailureReason.MALFORMED_HEADER,
                        "HTTP request contains disallowed control characters in a header value."
                );
            }
            String lower = rawName.toLowerCase(Locale.ROOT);
            if (isForbiddenSignatureAlias(lower)) {
                return HttpHeaderInspection.fail(
                        FailureReason.FORBIDDEN_HEADER_ALIAS,
                        "Non-canonical webhook signature header alias rejected; only "
                                + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is permitted."
                );
            }
            if ("x-webhook-signature".equals(lower)) {
                signatureCount++;
                if (signatureCount > 1) {
                    return HttpHeaderInspection.fail(
                            FailureReason.DUPLICATE_SIGNATURE_HEADER,
                            "Duplicate " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " headers are not permitted."
                    );
                }
                signatureValue = rawVal;
            } else if ("content-length".equals(lower)) {
                contentLengthCount++;
                if (contentLengthCount > 1 || rawVal == null) {
                    return HttpHeaderInspection.fail(
                            FailureReason.INVALID_CONTENT_LENGTH,
                            "Duplicate or empty Content-Length headers are not permitted."
                    );
                }
                Long parsedCl = parseStrictContentLength(rawVal.trim());
                if (parsedCl == null) {
                    return HttpHeaderInspection.fail(
                            FailureReason.INVALID_CONTENT_LENGTH,
                            "Content-Length header is malformed."
                    );
                }
                contentLength = parsedCl;
            } else if ("transfer-encoding".equals(lower)) {
                transferEncodingCount++;
                if (transferEncodingCount > 1 || !isAllowedTransferEncoding(rawVal)) {
                    return HttpHeaderInspection.fail(
                            FailureReason.INVALID_TRANSFER_ENCODING,
                            "Unsupported, duplicate, or malformed Transfer-Encoding header."
                    );
                }
            } else if ("content-encoding".equals(lower)) {
                if (!isIdentityContentEncoding(rawVal)) {
                    return HttpHeaderInspection.fail(
                            FailureReason.UNSUPPORTED_CONTENT_ENCODING,
                            "Compressed or non-identity Content-Encoding is not permitted for webhooks."
                    );
                }
            } else if ("content-type".equals(lower)) {
                contentTypeCount++;
                contentTypeValue = rawVal;
            }
        }

        if (contentLength != null && transferEncodingCount > 0) {
            return HttpHeaderInspection.fail(
                    FailureReason.INVALID_CONTENT_LENGTH,
                    "Conflicting Content-Length and Transfer-Encoding headers are not permitted."
            );
        }
        if (contentLength != null && contentLength > (long) maxBodyBytes) {
            return HttpHeaderInspection.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook Content-Length exceeds maximum allowed size (" + maxBodyBytes + " bytes)."
            );
        }
        if (strictJsonContentType) {
            if (contentTypeCount != 1 || !isJsonMediaType(contentTypeValue)) {
                return HttpHeaderInspection.fail(
                        FailureReason.UNSUPPORTED_MEDIA_TYPE,
                        "Webhook endpoint requires Content-Type: application/json."
                );
            }
        }
        if (signatureCount == 0 || signatureValue == null || signatureValue.isEmpty()) {
            return HttpHeaderInspection.fail(
                    FailureReason.MISSING_SIGNATURE,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        return HttpHeaderInspection.ok(signatureValue, contentLength);
    }

    private static boolean hasForbiddenHeaderValueControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if ((c <= 0x08) || (c >= 0x0A && c <= 0x1F) || (c >= 0x7F && c <= 0x9F)) {
                return true;
            }
        }
        return false;
    }

    private static Long parseStrictContentLength(String trimmed) {
        if (trimmed.isEmpty() || trimmed.length() > 18) {
            return null;
        }
        if (trimmed.length() > 1 && trimmed.charAt(0) == '0') {
            return null;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
        }
        try {
            long val = Long.parseLong(trimmed);
            return val >= 0L ? val : null;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static boolean isAllowedTransferEncoding(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        return "chunked".equals(value.trim().toLowerCase(Locale.ROOT));
    }

    private static boolean isIdentityContentEncoding(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        String[] parts = value.split(",", -1);
        for (String part : parts) {
            if (!"identity".equals(part.trim().toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isJsonMediaType(String contentType) {
        if (contentType == null || contentType.isBlank()) {
            return false;
        }
        String[] segments = contentType.split(";", -1);
        String essence = segments[0].trim().toLowerCase(Locale.ROOT);
        if (!"application/json".equals(essence)) {
            return false;
        }
        boolean seenCharset = false;
        for (int i = 1; i < segments.length; i++) {
            String param = segments[i].trim();
            if (param.isEmpty()) {
                return false;
            }
            int eq = param.indexOf('=');
            if (eq < 1 || eq == param.length() - 1) {
                return false;
            }
            String pName = param.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String pVal = param.substring(eq + 1).trim();
            if (pVal.length() >= 2 && pVal.charAt(0) == '"' && pVal.charAt(pVal.length() - 1) == '"') {
                pVal = pVal.substring(1, pVal.length() - 1).trim();
            }
            if ("charset".equals(pName)) {
                if (seenCharset || !"utf-8".equals(pVal.toLowerCase(Locale.ROOT))) {
                    return false;
                }
                seenCharset = true;
            }
        }
        return true;
    }

    private static void runConstantWorkDummyHmac(long timestampSeconds, byte[] rawBody, List<byte[]> digests) {
        byte[] dummyDigest = computeHmac(DUMMY_TIMING_KEY_BYTES, timestampSeconds, rawBody);
        for (byte[] candidate : digests) {
            MessageDigest.isEqual(candidate, dummyDigest);
        }
    }

    private static boolean isForbiddenSignatureAlias(String lowerHeaderName) {
        if ("x-webhook-signature".equals(lowerHeaderName)) {
            return false;
        }
        if (lowerHeaderName.contains("webhook-signature")
                || lowerHeaderName.equals("x-signature")
                || lowerHeaderName.equals("x-hub-signature")
                || lowerHeaderName.equals("x-hub-signature-256")
                || lowerHeaderName.equals("webhook-sig")) {
            return true;
        }
        return lowerHeaderName.contains("paymos")
                && (lowerHeaderName.contains("signature") || lowerHeaderName.contains("webhook"));
    }

    static String decodeStrictUtf8Body(byte[] rawBody) {
        if (rawBody == null) {
            return null;
        }
        try {
            String text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(rawBody))
                    .toString();
            return text.startsWith("\uFEFF") ? text.substring(1) : text;
        } catch (CharacterCodingException ex) {
            return null;
        }
    }

    private static ParsedEvent tryParseEnvelope(byte[] rawBody) {
        String jsonText = decodeStrictUtf8Body(rawBody);
        if (jsonText == null) {
            return null;
        }
        try {
            Map<String, Object> root = PaymosJson.parseObject(jsonText);
            String eventId = PaymosJson.getString(root, "event_id");
            String eventType = PaymosJson.getString(root, "event_type");
            Long version = PaymosJson.getLong(root, "version");
            Long occurredAt = PaymosJson.getLong(root, "occurred_at");
            Map<String, Object> data = PaymosJson.getObject(root, "data");
            if (eventId == null
                    || PaymosRedactor.containsWhitespaceOrControl(eventId)
                    || eventType == null || eventType.isBlank() || PaymosRedactor.containsControlChar(eventType)
                    || version == null || version < 1L || version > Integer.MAX_VALUE
                    || occurredAt == null || occurredAt <= 0L || occurredAt > PaymosCatalog.MAX_UNIX_TIMESTAMP
                    || data == null) {
                return null;
            }
            String safeEventId;
            try {
                safeEventId = PaymosCheckoutUrl.validateSafeIdentifier(eventId, "event_id");
            } catch (IllegalArgumentException ex) {
                return null;
            }
            if (!safeEventId.equals(eventId)) {
                return null;
            }
            return new ParsedEvent(safeEventId, eventType, version.intValue(), occurredAt, data);
        } catch (PaymosJson.JsonException ex) {
            return null;
        }
    }

    private static boolean isOutsideTolerance(long nowSeconds, long timestampSeconds, long toleranceSeconds) {
        BigInteger diff = BigInteger.valueOf(nowSeconds).subtract(BigInteger.valueOf(timestampSeconds)).abs();
        return diff.compareTo(BigInteger.valueOf(toleranceSeconds)) > 0;
    }

    private static byte[] computeHmac(byte[] secretBytes, long timestampSeconds, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secretBytes, HMAC_ALGORITHM));
            mac.update((timestampSeconds + ".").getBytes(StandardCharsets.US_ASCII));
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    private static ParsedHeader parseHeader(String header) {
        if (header == null || header.isEmpty()) {
            return null;
        }
        if (header.length() > MAX_HEADER_BYTES
                || header.getBytes(StandardCharsets.UTF_8).length > MAX_HEADER_BYTES) {
            return null;
        }
        if (PaymosRedactor.containsControlChar(header) || !PaymosCheckoutUrl.isPrintableAsciiOnly(header)) {
            return null;
        }

        String[] parts = header.split(",", -1);
        Long timestamp = null;
        int timestampCount = 0;
        List<byte[]> validDigests = new ArrayList<>();

        for (String part : parts) {
            if (part.isEmpty()) {
                return null;
            }
            int eq = part.indexOf('=');
            if (eq < 1 || eq == part.length() - 1) {
                return null;
            }
            String key = part.substring(0, eq);
            String value = part.substring(eq + 1);

            if ("t".equals(key)) {
                timestampCount++;
                if (timestampCount > 1 || !PaymosSigner.isCanonicalPositiveTimestamp(value)) {
                    return null;
                }
                timestamp = Long.parseLong(value);
            } else if ("v1".equals(key)) {
                if (validDigests.size() >= MAX_V1_SIGNATURES || !isSixtyFourLowerHex(value)) {
                    return null;
                }
                validDigests.add(LOWER_HEX.parseHex(value));
            } else {
                return null;
            }
        }

        if (timestamp == null || timestamp <= 0L || timestampCount != 1 || validDigests.isEmpty()) {
            return null;
        }
        return new ParsedHeader(timestamp, List.copyOf(validDigests));
    }

    private static boolean isSixtyFourLowerHex(String value) {
        if (value == null || value.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static String firstNonBlank(String... candidates) {
        for (String c : candidates) {
            if (c != null && !c.isBlank()) {
                return c;
            }
        }
        return null;
    }
}
