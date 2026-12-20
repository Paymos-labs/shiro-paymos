package io.paymos.shiro;

import java.util.Objects;
import org.apache.shiro.authc.AuthenticationException;

/**
 * Structured Apache Shiro {@link AuthenticationException} carrying a scrubbed, fail-closed
 * RFC 9457 {@link PaymosProblemDetails} envelope for Paymos webhook rejections.
 *
 * <p>All detail text is pre-scrubbed through {@link PaymosRedactor} and NEVER exposes raw signing
 * secrets, signature digests, or unredacted request payloads.
 */
public final class PaymosWebhookAuthenticationException extends AuthenticationException {

    private static final long serialVersionUID = 1L;

    /** HTTP status code associated with this rejection ({@code 400..599}). */
    private final int httpStatus;
    /** Canonical machine-readable Paymos error code. */
    private final String errorCode;
    /** Scrubbed RFC 9457 Problem Details payload safe to return to HTTP callers. */
    private final transient PaymosProblemDetails problemDetails;
    /** Optional verifier failure category for server-side telemetry. */
    private final PaymosWebhookVerifier.FailureReason failureReason;

    /**
     * Constructs a webhook authentication exception with a pre-scrubbed RFC 9457 Problem Details payload.
     *
     * @param problemDetails pre-scrubbed RFC 9457 Problem Details
     * @param failureReason optional verifier failure category, or {@code null}
     */
    public PaymosWebhookAuthenticationException(
            PaymosProblemDetails problemDetails,
            PaymosWebhookVerifier.FailureReason failureReason
    ) {
        super(Objects.requireNonNull(problemDetails, "problemDetails").detail());
        this.problemDetails = problemDetails;
        this.httpStatus = problemDetails.status();
        this.errorCode = problemDetails.code() != null
                ? problemDetails.code()
                : PaymosProblemDetails.defaultCodeForStatus(problemDetails.status());
        this.failureReason = failureReason;
    }

    /**
     * Returns the HTTP status code to emit for this failure.
     *
     * @return HTTP status code ({@code 400..599})
     */
    public int httpStatus() {
        return httpStatus;
    }

    /**
     * Returns the canonical machine-readable error code.
     *
     * @return canonical error code
     */
    public String errorCode() {
        return errorCode;
    }

    /**
     * Returns the scrubbed RFC 9457 {@link PaymosProblemDetails} payload safe for HTTP output.
     *
     * @return RFC 9457 Problem Details
     */
    public PaymosProblemDetails problemDetails() {
        if (problemDetails != null) {
            return problemDetails;
        }
        return PaymosProblemDetails.localError(
                httpStatus,
                errorCode,
                PaymosProblemDetails.defaultTitleForStatus(httpStatus),
                PaymosProblemDetails.defaultTitleForStatus(httpStatus)
        );
    }

    /**
     * Returns the optional underlying verifier {@link PaymosWebhookVerifier.FailureReason}.
     *
     * @return verifier failure reason, or {@code null}
     */
    public PaymosWebhookVerifier.FailureReason failureReason() {
        return failureReason;
    }
}
