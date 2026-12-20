package io.paymos.shiro;

import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Ergonomic Merchant API v1 request signer for Apache Shiro-protected applications calling
 * {@code https://api.paymos.io}.
 *
 * <p>Enforces:
 * <ul>
 *   <li>Strict origin lock to {@code https://api.paymos.io} (with explicit loopback-only
 *       {@code allowLoopbackHttp} opt-in for {@code http://127.0.0.1[:port]},
 *       {@code http://localhost[:port]}, and {@code http://[::1][:port]} mock servers).</li>
 *   <li>Matching Live/Sandbox credentials ({@code pk_live_*}/{@code rk_live_*} with
 *       {@code sk_live_*}; {@code pk_test_*}/{@code rk_test_*} with {@code sk_test_*}).</li>
 *   <li>Route-to-key role guards (Payment {@code pk_*} vs. Payout {@code rk_*}; unsigned
 *       {@code GET /v1/time}; sandbox-only {@code /v1/sandbox/*}).</li>
 *   <li>Canonical {@code Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}},
 *       {@code X-Request-Timestamp}, and {@code User-Agent: paymos-shiro/1.0.0} headers.</li>
 * </ul>
 */
public final class PaymosMerchantSigner {

    private final String apiKey;
    private final PaymosSecretSupplier apiSecretSupplier;
    private final PaymosRedactor.KeyMetadata keyMetadata;
    private final String baseUrl;
    private final LongSupplier clockSeconds;

    private PaymosMerchantSigner(
            String apiKey,
            PaymosSecretSupplier apiSecretSupplier,
            String baseUrl,
            boolean allowLoopbackHttp,
            LongSupplier clockSeconds
    ) {
        this.apiKey = Objects.requireNonNull(apiKey, "apiKey");
        this.apiSecretSupplier = Objects.requireNonNull(apiSecretSupplier, "apiSecretSupplier");
        String initialSecret = apiSecretSupplier.get();
        this.keyMetadata = PaymosRedactor.validateCredentialPair(apiKey, initialSecret);
        this.baseUrl = PaymosCheckoutUrl.validateApiBaseUrl(baseUrl, allowLoopbackHttp);
        this.clockSeconds = Objects.requireNonNull(clockSeconds, "clockSeconds");
    }

    /**
     * Creates a signer locked to {@code https://api.paymos.io} using static validated credentials.
     *
     * @param apiKey Paymos Merchant API key ({@code pk_*}, {@code rk_*})
     * @param apiSecret Paymos Merchant API signing secret ({@code sk_*})
     * @return configured {@link PaymosMerchantSigner}
     */
    public static PaymosMerchantSigner create(String apiKey, String apiSecret) {
        return create(apiKey, maskedSupplier(apiSecret), PaymosCatalog.API_BASE_URL, false,
                () -> Instant.now().getEpochSecond());
    }

    /**
     * Creates a signer locked to {@code https://api.paymos.io} using a dynamic secret supplier.
     *
     * @param apiKey Paymos Merchant API key ({@code pk_*}, {@code rk_*})
     * @param apiSecretSupplier supplier resolving the matching {@code sk_*} signing secret
     * @return configured {@link PaymosMerchantSigner}
     */
    public static PaymosMerchantSigner create(String apiKey, PaymosSecretSupplier apiSecretSupplier) {
        return create(apiKey, apiSecretSupplier, PaymosCatalog.API_BASE_URL, false,
                () -> Instant.now().getEpochSecond());
    }

    /**
     * Creates a signer with explicit origin, optional loopback HTTP opt-in, and injectable clock.
     *
     * @param apiKey Paymos Merchant API key
     * @param apiSecretSupplier supplier resolving the matching {@code sk_*} signing secret
     * @param baseUrl API origin ({@code https://api.paymos.io} or loopback when {@code allowLoopbackHttp} is true)
     * @param allowLoopbackHttp {@code true} to allow canonical loopback HTTP mock servers
     * @param clockSeconds UTC epoch-second clock supplier
     * @return configured {@link PaymosMerchantSigner}
     */
    public static PaymosMerchantSigner create(
            String apiKey,
            PaymosSecretSupplier apiSecretSupplier,
            String baseUrl,
            boolean allowLoopbackHttp,
            LongSupplier clockSeconds
    ) {
        return new PaymosMerchantSigner(apiKey, apiSecretSupplier, baseUrl, allowLoopbackHttp, clockSeconds);
    }

    /**
     * Returns the validated key role, environment, and masked key representation.
     *
     * @return key metadata
     */
    public PaymosRedactor.KeyMetadata keyMetadata() {
        return keyMetadata;
    }

    /**
     * Returns the locked API origin URL without trailing slash.
     *
     * @return locked API origin
     */
    public String baseUrl() {
        return baseUrl;
    }

    /**
     * Resolves a validated API path and optional RFC 3986 canonical query string against the locked origin.
     *
     * @param path canonical API path starting with {@code '/'}
     * @param queryParams optional query parameters map
     * @return resolved request {@link URI}
     */
    public URI resolveRequestUri(String path, Map<String, ?> queryParams) {
        String validPath = PaymosCheckoutUrl.validateApiPath(path);
        String canonicalQuery = PaymosSigner.buildQuery(queryParams);
        return URI.create(baseUrl + validPath + canonicalQuery);
    }

    /**
     * Signs a Paymos Merchant API request using the configured UTC clock.
     *
     * @param method HTTP method token
     * @param path canonical API request path
     * @param queryParams optional query parameters map
     * @param body raw UTF-8 request body bytes, or {@code null}/empty
     * @return immutable {@link PaymosSigner.SignedRequest}
     */
    public PaymosSigner.SignedRequest signRequest(
            String method,
            String path,
            Map<String, ?> queryParams,
            byte[] body
    ) {
        return signRequest(method, path, queryParams, body, clockSeconds.getAsLong());
    }

    /**
     * Signs a Paymos Merchant API request with an explicit Unix timestamp in seconds.
     *
     * @param method HTTP method token
     * @param path canonical API request path
     * @param queryParams optional query parameters map
     * @param body raw UTF-8 request body bytes, or {@code null}/empty
     * @param timestampSeconds positive Unix epoch seconds
     * @return immutable {@link PaymosSigner.SignedRequest}
     */
    public PaymosSigner.SignedRequest signRequest(
            String method,
            String path,
            Map<String, ?> queryParams,
            byte[] body,
            long timestampSeconds
    ) {
        String secret = apiSecretSupplier.get();
        return PaymosSigner.signRequest(apiKey, secret, method, path, queryParams, body, timestampSeconds);
    }

    /**
     * Signs a Paymos Merchant API request from a UTF-8 string body.
     *
     * @param method HTTP method token
     * @param path canonical API request path
     * @param queryParams optional query parameters map
     * @param body UTF-8 request body string, or {@code null}/empty
     * @param timestampSeconds positive Unix epoch seconds
     * @return immutable {@link PaymosSigner.SignedRequest}
     */
    public PaymosSigner.SignedRequest signRequest(
            String method,
            String path,
            Map<String, ?> queryParams,
            String body,
            long timestampSeconds
    ) {
        if (body != null && PaymosRedactor.containsUnpairedSurrogate(body)) {
            throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.");
        }
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return signRequest(method, path, queryParams, bytes, timestampSeconds);
    }

    /**
     * Configures a JDK {@link HttpRequest.Builder} with the locked target {@link URI}, canonical
     * {@code Authorization: HMAC-SHA256 ...}, {@code X-Request-Timestamp}, {@code User-Agent},
     * and {@code Accept: application/json} headers.
     *
     * @param builder JDK HTTP request builder
     * @param method HTTP method token
     * @param path canonical API request path
     * @param queryParams optional query parameters map
     * @param body raw UTF-8 request body bytes, or {@code null}/empty
     * @param timestampSeconds positive Unix epoch seconds
     * @return the resulting {@link PaymosSigner.SignedRequest}
     */
    public PaymosSigner.SignedRequest applyToHttpRequestBuilder(
            HttpRequest.Builder builder,
            String method,
            String path,
            Map<String, ?> queryParams,
            byte[] body,
            long timestampSeconds
    ) {
        Objects.requireNonNull(builder, "builder");
        PaymosSigner.SignedRequest signed = signRequest(method, path, queryParams, body, timestampSeconds);
        builder.uri(resolveRequestUri(path, queryParams));
        builder.setHeader(PaymosCatalog.AUTHORIZATION_HEADER, signed.authorization());
        builder.setHeader(PaymosCatalog.REQUEST_TIMESTAMP_HEADER, signed.timestamp());
        builder.setHeader("User-Agent", PaymosCatalog.USER_AGENT);
        builder.setHeader("Accept", "application/json");
        if (body != null && body.length > 0) {
            builder.setHeader("Content-Type", "application/json; charset=utf-8");
        }
        return signed;
    }

    private static PaymosSecretSupplier maskedSupplier(String secret) {
        return new PaymosSecretSupplier() {
            private static final long serialVersionUID = 1L;

            @Override
            public String get() {
                return secret;
            }

            @Override
            public String toString() {
                return "****";
            }
        };
    }

    @Override
    public String toString() {
        return "PaymosMerchantSigner[key=" + keyMetadata.maskedKey()
                + ", role=" + keyMetadata.role().displayName()
                + ", environment=" + keyMetadata.environment().displayName()
                + ", baseUrl=" + baseUrl
                + "]";
    }
}
