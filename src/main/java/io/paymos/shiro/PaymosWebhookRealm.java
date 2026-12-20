package io.paymos.shiro;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.LongSupplier;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authc.credential.CredentialsMatcher;
import org.apache.shiro.authz.AuthorizationInfo;
import org.apache.shiro.authz.SimpleAuthorizationInfo;
import org.apache.shiro.realm.AuthorizingRealm;
import org.apache.shiro.subject.PrincipalCollection;

/**
 * Apache Shiro 2.x {@link AuthorizingRealm} that authenticates incoming Paymos webhooks via
 * {@link PaymosWebhookAuthenticationToken} and authorizes verified {@link PaymosWebhookPrincipal}
 * subjects with least-privilege Paymos roles and wildcard permissions.
 *
 * <p>Supports both programmatic configuration and standard {@code shiro.ini} JavaBean properties.
 * Security architecture:
 * <ul>
 *   <li>Constant-time dual-secret rotation ({@code primarySecretSupplier} + optional
 *       {@code previousSecretSupplier}) evaluated across all {@code (secret, v1)} pairs without
 *       short-circuiting.</li>
 *   <li>Zero secret-presence oracle: missing or invalid secrets execute a constant-work dummy
 *       HMAC-SHA256 using an internal non-prefixed timing pad and always fail closed with HTTP
 *       {@code 401 Unauthorized}.</li>
 *   <li>Realm-bound HMAC-SHA256 verification proof {@link CredentialsMatcher}: raw webhook signing
 *       secrets are NEVER stored in {@link SimpleAuthenticationInfo} or compared via plaintext
 *       string equality.</li>
 *   <li>Shiro authentication caching is strictly disabled so every webhook delivery undergoes
 *       fresh cryptographic signature and replay-window verification.</li>
 *   <li>Strict RFC 8259 JSON envelope parsing, full Paymos Merchant API domain-invariant
 *       enforcement, optional {@code "live"}/{@code "sandbox"} environment pinning, and optional
 *       {@link PaymosEventReplayStore} deduplication keyed by {@code <live|test>:<event_id>}.</li>
 *   <li>Maps verified deliveries to Shiro roles ({@code paymos:webhook}, {@code paymos:env:live}
 *       or {@code paymos:env:sandbox}) and wildcard permissions ({@code paymos:event:<event>},
 *       {@code paymos:env:<env>:<event>}, {@code paymos:category:<category>}), enabling standard
 *       {@code @RequiresRoles} and {@code @RequiresPermissions} checks.</li>
 * </ul>
 */
public final class PaymosWebhookRealm extends AuthorizingRealm {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final PaymosProblemDetails PROBLEM_UNAUTHORIZED = PaymosProblemDetails.localError(
            401, "invalid_signature", "Unauthorized",
            "Webhook signature verification failed.");
    private static final PaymosProblemDetails PROBLEM_PAYLOAD_TOO_LARGE = PaymosProblemDetails.localError(
            413, "payload_too_large", "Payload Too Large",
            "Webhook payload exceeds maximum allowed size.");
    private static final PaymosProblemDetails PROBLEM_FORBIDDEN_ALIAS = PaymosProblemDetails.localError(
            400, "forbidden_header_alias", "Bad Request",
            "Non-canonical webhook signature header alias rejected; send X-Webhook-Signature only.");
    private static final PaymosProblemDetails PROBLEM_INVALID_ENVELOPE = PaymosProblemDetails.localError(
            400, "invalid_envelope", "Bad Request",
            "Webhook payload failed strict RFC 8259 JSON parsing or lacked required envelope fields.");
    private static final PaymosProblemDetails PROBLEM_ENVIRONMENT_MISMATCH = PaymosProblemDetails.localError(
            400, "environment_mismatch", "Bad Request",
            "Webhook delivery environment does not match configured expectedEnvironment.");
    private static final PaymosProblemDetails PROBLEM_DUPLICATE_EVENT = PaymosProblemDetails.localError(
            409, "duplicate_event", "Conflict",
            "Webhook event has already been processed.");
    private static final PaymosProblemDetails PROBLEM_REPLAY_STORE_UNAVAILABLE = PaymosProblemDetails.localError(
            503, "replay_store_unavailable", "Service Unavailable",
            "Webhook replay protection store is temporarily unavailable.");

    private final byte[] realmProofKey;
    private final ProofCredentialsMatcher proofMatcher;

    private volatile PaymosSecretSupplier primarySecretSupplier;
    private volatile PaymosSecretSupplier previousSecretSupplier;
    private volatile long toleranceSeconds = PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    private volatile int maxBodyBytes = PaymosCatalog.DEFAULT_WEBHOOK_MAX_BODY_BYTES;
    private volatile String expectedEnvironment = "any";
    private volatile PaymosEventReplayStore replayStore;
    private volatile boolean rejectDuplicates = true;
    private volatile long replayTtlSeconds = InMemoryPaymosEventReplayStore.DEFAULT_TTL_SECONDS;
    private volatile LongSupplier clockSeconds = () -> Instant.now().getEpochSecond();

    /**
     * Internal realm-bound verification proof placed in {@link SimpleAuthenticationInfo} credentials.
     * Contains only an ephemeral HMAC-SHA256 proof digest — never raw signing secrets.
     */
    private static final class VerificationProof {
        private final byte[] proofDigest;
        private final int tokenIdentityHash;

        VerificationProof(byte[] proofDigest, int tokenIdentityHash) {
            this.proofDigest = Arrays.copyOf(proofDigest, proofDigest.length);
            this.tokenIdentityHash = tokenIdentityHash;
        }

        byte[] proofDigestUnsafe() {
            return proofDigest;
        }

        boolean matchesToken(PaymosWebhookAuthenticationToken token) {
            return System.identityHashCode(token) == tokenIdentityHash;
        }

        @Override
        public String toString() {
            return "PaymosVerificationProof[verified]";
        }
    }

    /**
     * Internal {@link CredentialsMatcher} validating the realm's ephemeral HMAC-SHA256 verification
     * proof and raw-body SHA-256 binding in constant time via {@link MessageDigest#isEqual}.
     */
    private static final class ProofCredentialsMatcher implements CredentialsMatcher {
        private final byte[] realmProofKey;

        ProofCredentialsMatcher(byte[] realmProofKey) {
            this.realmProofKey = realmProofKey;
        }

        @Override
        public boolean doCredentialsMatch(AuthenticationToken token, AuthenticationInfo info) {
            if (!(token instanceof PaymosWebhookAuthenticationToken authToken) || info == null) {
                return false;
            }
            if (info.getPrincipals() == null) {
                return false;
            }
            PaymosWebhookPrincipal principal = info.getPrincipals().oneByType(PaymosWebhookPrincipal.class);
            Object creds = info.getCredentials();
            if (principal == null || !(creds instanceof VerificationProof proof)) {
                return false;
            }
            if (!proof.matchesToken(authToken)) {
                return false;
            }
            byte[] tokenShaAscii = authToken.rawBodySha256().getBytes(StandardCharsets.US_ASCII);
            byte[] principalShaAscii = principal.rawBodySha256AsciiBytes();
            boolean bodyBound = MessageDigest.isEqual(tokenShaAscii, principalShaAscii);
            byte[] expectedProof = computeVerificationProof(
                    realmProofKey,
                    authToken.rawBodySha256(),
                    principal.eventId(),
                    principal.verifiedAt(),
                    principal.environment()
            );
            boolean proofValid = MessageDigest.isEqual(proof.proofDigestUnsafe(), expectedProof);
            return bodyBound & proofValid;
        }
    }

    /**
     * Creates a {@link PaymosWebhookRealm} with default fail-closed settings (suitable for
     * {@code shiro.ini} instantiation followed by bean setter configuration).
     */
    public PaymosWebhookRealm() {
        this.realmProofKey = new byte[32];
        RANDOM.nextBytes(this.realmProofKey);
        this.proofMatcher = new ProofCredentialsMatcher(this.realmProofKey);
        setName("paymosWebhookRealm");
        setAuthenticationTokenClass(PaymosWebhookAuthenticationToken.class);
        super.setCredentialsMatcher(this.proofMatcher);
        super.setAuthenticationCachingEnabled(false);
        super.setAuthorizationCachingEnabled(false);
    }

    /**
     * Creates a {@link PaymosWebhookRealm} configured with a dynamic primary signing secret supplier.
     *
     * @param primarySecretSupplier supplier resolving the primary {@code whsec_*} signing secret
     */
    public PaymosWebhookRealm(PaymosSecretSupplier primarySecretSupplier) {
        this();
        setPrimarySecretSupplier(primarySecretSupplier);
    }

    /**
     * Creates a {@link PaymosWebhookRealm} configured with primary and optional previous rotated
     * signing secret suppliers.
     *
     * @param primarySecretSupplier supplier resolving the primary {@code whsec_*} signing secret
     * @param previousSecretSupplier optional supplier resolving the previous rotated {@code whsec_*} secret
     */
    public PaymosWebhookRealm(
            PaymosSecretSupplier primarySecretSupplier,
            PaymosSecretSupplier previousSecretSupplier
    ) {
        this();
        setPrimarySecretSupplier(primarySecretSupplier);
        setPreviousSecretSupplier(previousSecretSupplier);
    }

    /**
     * Creates a {@link PaymosWebhookRealm} backed by a static validated {@code whsec_*} secret.
     *
     * @param webhookSecret valid primary {@code whsec_*} signing secret
     * @return configured {@link PaymosWebhookRealm}
     */
    public static PaymosWebhookRealm withSecret(String webhookSecret) {
        PaymosWebhookRealm realm = new PaymosWebhookRealm();
        realm.setWebhookSecret(webhookSecret);
        return realm;
    }

    /**
     * Configures a static validated primary {@code whsec_*} signing secret (ideal for {@code shiro.ini}).
     *
     * @param webhookSecret valid {@code whsec_*} signing secret, or {@code null} to clear
     */
    public void setWebhookSecret(String webhookSecret) {
        if (webhookSecret == null) {
            this.primarySecretSupplier = null;
            return;
        }
        if (!PaymosWebhookVerifier.isValidSecret(webhookSecret)) {
            throw new IllegalArgumentException(
                    "webhookSecret must be a valid Paymos whsec_* signing secret without whitespace or control characters.");
        }
        this.primarySecretSupplier = maskedSupplier(webhookSecret);
    }

    /**
     * Configures an optional static previous rotated {@code whsec_*} signing secret for zero-downtime rotation.
     *
     * @param previousWebhookSecret valid previous {@code whsec_*} signing secret, or {@code null} to clear
     */
    public void setPreviousWebhookSecret(String previousWebhookSecret) {
        if (previousWebhookSecret == null || previousWebhookSecret.isEmpty()) {
            this.previousSecretSupplier = null;
            return;
        }
        if (!PaymosWebhookVerifier.isValidSecret(previousWebhookSecret)) {
            throw new IllegalArgumentException(
                    "previousWebhookSecret must be null or a valid Paymos whsec_* signing secret without whitespace or control characters.");
        }
        this.previousSecretSupplier = maskedSupplier(previousWebhookSecret);
    }

    /**
     * Configures a dynamic supplier resolving the primary {@code whsec_*} signing secret.
     *
     * @param primarySecretSupplier secret supplier, or {@code null} to clear
     */
    public void setPrimarySecretSupplier(PaymosSecretSupplier primarySecretSupplier) {
        this.primarySecretSupplier = primarySecretSupplier;
    }

    /**
     * Configures a dynamic supplier resolving the optional previous rotated {@code whsec_*} signing secret.
     *
     * @param previousSecretSupplier secret supplier, or {@code null} to clear
     */
    public void setPreviousSecretSupplier(PaymosSecretSupplier previousSecretSupplier) {
        this.previousSecretSupplier = previousSecretSupplier;
    }

    /**
     * Configures the replay-protection timestamp tolerance in seconds ({@code 0..86400}, default {@code 300}).
     *
     * @param toleranceSeconds tolerance in seconds
     */
    public void setToleranceSeconds(long toleranceSeconds) {
        if (toleranceSeconds < PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS
                || toleranceSeconds > PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS) {
            throw new IllegalArgumentException(
                    "toleranceSeconds must be between "
                            + PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS + " and "
                            + PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS + ".");
        }
        this.toleranceSeconds = toleranceSeconds;
    }

    /**
     * Returns the configured replay-protection tolerance in seconds.
     *
     * @return tolerance seconds
     */
    public long getToleranceSeconds() {
        return toleranceSeconds;
    }

    /**
     * Configures the maximum accepted raw webhook body size in bytes ({@code 1..1048576}, default 1 MiB).
     *
     * @param maxBodyBytes max body size in bytes
     */
    public void setMaxBodyBytes(int maxBodyBytes) {
        if (maxBodyBytes < 1 || maxBodyBytes > PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "maxBodyBytes must be between 1 and " + PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES + ".");
        }
        this.maxBodyBytes = maxBodyBytes;
    }

    /**
     * Returns the configured maximum accepted raw webhook body size in bytes.
     *
     * @return max body bytes
     */
    public int getMaxBodyBytes() {
        return maxBodyBytes;
    }

    /**
     * Restricts accepted webhook deliveries to {@code "live"}, {@code "sandbox"}, or {@code "any"}.
     *
     * @param expectedEnvironment expected environment ({@code "live"}, {@code "sandbox"}, {@code "any"}, or {@code null})
     */
    public void setExpectedEnvironment(String expectedEnvironment) {
        this.expectedEnvironment = normalizeExpectedEnvironment(expectedEnvironment);
    }

    /**
     * Returns the configured expected environment ({@code "any"}, {@code "live"}, or {@code "sandbox"}).
     *
     * @return expected environment
     */
    public String getExpectedEnvironment() {
        return expectedEnvironment;
    }

    /**
     * Configures an optional {@link PaymosEventReplayStore} for {@code <live|test>:<event_id>}
     * replay and idempotency deduplication.
     *
     * @param replayStore replay store instance, or {@code null} to disable deduplication
     */
    public void setReplayStore(PaymosEventReplayStore replayStore) {
        this.replayStore = replayStore;
    }

    /**
     * Returns the configured {@link PaymosEventReplayStore}, or {@code null} if disabled.
     *
     * @return replay store or {@code null}
     */
    public PaymosEventReplayStore getReplayStore() {
        return replayStore;
    }

    /**
     * Controls whether duplicate deliveries observed by {@link #getReplayStore()} fail with HTTP
     * {@code 409 Conflict} ({@code true}, default) or authenticate with
     * {@link PaymosWebhookPrincipal#isDuplicate()} set to {@code true} ({@code false}).
     *
     * @param rejectDuplicates {@code true} to reject duplicates with HTTP 409
     */
    public void setRejectDuplicates(boolean rejectDuplicates) {
        this.rejectDuplicates = rejectDuplicates;
    }

    /**
     * Returns whether duplicate deliveries are rejected with HTTP {@code 409 Conflict}.
     *
     * @return {@code true} when duplicates are rejected
     */
    public boolean isRejectDuplicates() {
        return rejectDuplicates;
    }

    /**
     * Configures the replay-store entry TTL in seconds ({@code 1..604800}, default 24 hours).
     *
     * @param replayTtlSeconds replay entry TTL in seconds
     */
    public void setReplayTtlSeconds(long replayTtlSeconds) {
        if (replayTtlSeconds < 1L || replayTtlSeconds > InMemoryPaymosEventReplayStore.MAX_TTL_SECONDS) {
            throw new IllegalArgumentException(
                    "replayTtlSeconds must be between 1 and "
                            + InMemoryPaymosEventReplayStore.MAX_TTL_SECONDS + ".");
        }
        this.replayTtlSeconds = replayTtlSeconds;
    }

    /**
     * Returns the configured replay-store TTL in seconds.
     *
     * @return replay TTL in seconds
     */
    public long getReplayTtlSeconds() {
        return replayTtlSeconds;
    }

    /**
     * Configures an injectable UTC epoch-second clock supplier (primarily for deterministic testing).
     *
     * @param clockSeconds epoch-second clock supplier
     */
    public void setClockSeconds(LongSupplier clockSeconds) {
        this.clockSeconds = Objects.requireNonNull(clockSeconds, "clockSeconds");
    }

    /**
     * Rejects replacing the internal verification proof {@link CredentialsMatcher} with external
     * plaintext or permissive matchers.
     *
     * @param credentialsMatcher candidate credentials matcher
     */
    @Override
    public void setCredentialsMatcher(CredentialsMatcher credentialsMatcher) {
        if (this.proofMatcher == null) {
            // Superclass AuthenticatingRealm constructor calls setCredentialsMatcher before subclass fields initialize.
            super.setCredentialsMatcher(credentialsMatcher);
            return;
        }
        if (credentialsMatcher != this.proofMatcher) {
            throw new UnsupportedOperationException(
                    "PaymosWebhookRealm enforces its internal constant-time verification proof CredentialsMatcher.");
        }
        super.setCredentialsMatcher(credentialsMatcher);
    }

    /**
     * Rejects enabling Shiro authentication caching for stateless cryptographic webhook verification.
     *
     * @param authenticationCachingEnabled must be {@code false}
     */
    @Override
    public void setAuthenticationCachingEnabled(boolean authenticationCachingEnabled) {
        if (authenticationCachingEnabled) {
            throw new IllegalStateException(
                    "Authentication caching cannot be enabled on PaymosWebhookRealm; every webhook must be verified fresh.");
        }
        super.setAuthenticationCachingEnabled(false);
    }

    /**
     * Rejects enabling Shiro authorization caching because Paymos webhook permissions are scoped
     * per individual verified delivery rather than long-lived user accounts.
     *
     * @param authorizationCachingEnabled must be {@code false}
     */
    @Override
    public void setAuthorizationCachingEnabled(boolean authorizationCachingEnabled) {
        if (authorizationCachingEnabled) {
            throw new IllegalStateException(
                    "Authorization caching cannot be enabled on PaymosWebhookRealm; permissions are scoped per verified webhook.");
        }
        super.setAuthorizationCachingEnabled(false);
    }

    @Override
    public boolean supports(AuthenticationToken token) {
        return token instanceof PaymosWebhookAuthenticationToken;
    }

    @Override
    protected AuthenticationInfo doGetAuthenticationInfo(AuthenticationToken token) throws AuthenticationException {
        if (!(token instanceof PaymosWebhookAuthenticationToken authToken)) {
            return null;
        }

        byte[] rawBody = authToken.rawBodyUnsafe();
        long nowSeconds = authToken.receivedAtEpochSeconds() != null
                ? authToken.receivedAtEpochSeconds()
                : clockSeconds.getAsLong();

        List<String> candidateSecrets = resolveCandidateSecrets();
        PaymosWebhookVerifier.VerificationResult verification = PaymosWebhookVerifier.verify(
                candidateSecrets,
                authToken.signatureHeader(),
                rawBody,
                Long.valueOf(nowSeconds),
                Long.valueOf(toleranceSeconds),
                maxBodyBytes
        );

        if (!verification.valid()) {
            throw failAuth(authToken, mapVerificationFailureProblem(verification.reason()), verification.reason());
        }

        PaymosWebhookVerifier.ParsedEvent parsed = verification.event();
        if (parsed == null) {
            throw failAuth(
                    authToken,
                    PROBLEM_INVALID_ENVELOPE,
                    PaymosWebhookVerifier.FailureReason.INVALID_ENVELOPE
            );
        }

        PaymosWebhookVerifier.DomainCheckResult domainCheck =
                PaymosWebhookVerifier.validateDomainInvariants(parsed);
        if (!domainCheck.valid()) {
            String[] activeSecrets = candidateSecrets.toArray(String[]::new);
            String safeCode = domainCheck.code() != null ? domainCheck.code() : "domain_violation";
            PaymosProblemDetails domainProblem = PaymosProblemDetails.localError(
                    400,
                    safeCode,
                    "Webhook Domain Validation Failed",
                    domainCheck.message(),
                    activeSecrets
            );
            throw failAuth(
                    authToken,
                    domainProblem,
                    PaymosWebhookVerifier.FailureReason.DOMAIN_VIOLATION
            );
        }

        String effectiveExpectedEnv = authToken.expectedEnvironment() != null
                ? authToken.expectedEnvironment()
                : this.expectedEnvironment;
        if (!matchesExpectedEnvironment(parsed.isTestFlag(), effectiveExpectedEnv)) {
            throw failAuth(
                    authToken,
                    PROBLEM_ENVIRONMENT_MISMATCH,
                    PaymosWebhookVerifier.FailureReason.DOMAIN_VIOLATION
            );
        }

        // Optional environment-isolated replay / idempotency deduplication keyed by <live|test>:<event_id>
        boolean duplicate = false;
        PaymosEventReplayStore store = this.replayStore;
        if (store != null) {
            String dedupKey = (parsed.isTest() ? "test:" : "live:") + parsed.eventId();
            Optional<String> leaseToken;
            try {
                leaseToken = store.tryAcquire(dedupKey, this.replayTtlSeconds);
            } catch (RuntimeException ex) {
                throw failAuth(authToken, PROBLEM_REPLAY_STORE_UNAVAILABLE, null);
            }
            if (leaseToken.isPresent()) {
                authToken.attachReplayLease(
                        new PaymosWebhookAuthenticationToken.ReplayLease(store, dedupKey, leaseToken.get()));
            } else {
                if (this.rejectDuplicates) {
                    throw failAuth(authToken, PROBLEM_DUPLICATE_EVENT, null);
                }
                duplicate = true;
            }
        }

        PaymosWebhookPrincipal principal = buildPrincipal(
                parsed,
                verification.timestamp(),
                authToken.rawBodySha256(),
                verification.matchedSecretIndex(),
                verification.matchedSignatureIndex(),
                duplicate
        );

        byte[] proofDigest = computeVerificationProof(
                this.realmProofKey,
                authToken.rawBodySha256(),
                principal.eventId(),
                principal.verifiedAt(),
                principal.environment()
        );
        VerificationProof proof = new VerificationProof(proofDigest, System.identityHashCode(authToken));
        return new SimpleAuthenticationInfo(principal, proof, getName());
    }

    @Override
    protected AuthorizationInfo doGetAuthorizationInfo(PrincipalCollection principals) {
        if (principals == null) {
            return null;
        }
        PaymosWebhookPrincipal principal = principals.oneByType(PaymosWebhookPrincipal.class);
        if (principal == null) {
            return null;
        }
        SimpleAuthorizationInfo info = new SimpleAuthorizationInfo();
        info.addRoles(principal.shiroRoles());
        info.addStringPermissions(principal.shiroPermissions());
        return info;
    }

    private List<String> resolveCandidateSecrets() {
        List<String> secrets = new ArrayList<>(2);
        PaymosSecretSupplier primary = this.primarySecretSupplier;
        if (primary != null) {
            try {
                String val = primary.get();
                if (val != null) {
                    secrets.add(val);
                }
            } catch (RuntimeException ex) {
                // Fail closed via constant-work dummy HMAC + uniform 401 (zero secret-presence oracle).
                return List.of();
            }
        }
        PaymosSecretSupplier previous = this.previousSecretSupplier;
        if (previous != null) {
            try {
                String val = previous.get();
                if (val != null && !val.isEmpty()) {
                    secrets.add(val);
                }
            } catch (RuntimeException ex) {
                return List.of();
            }
        }
        return secrets;
    }

    private static byte[] computeVerificationProof(
            byte[] realmProofKey,
            String rawBodySha256,
            String eventId,
            long verifiedAt,
            String environment
    ) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(realmProofKey, HMAC_ALGORITHM));
            String material = rawBodySha256 + ":" + eventId + ":" + verifiedAt + ":" + environment;
            return mac.doFinal(material.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    private static PaymosWebhookAuthenticationException failAuth(
            PaymosWebhookAuthenticationToken authToken,
            PaymosProblemDetails problem,
            PaymosWebhookVerifier.FailureReason reason
    ) {
        authToken.attachFailureProblem(problem);
        return new PaymosWebhookAuthenticationException(problem, reason);
    }

    private static PaymosProblemDetails mapVerificationFailureProblem(
            PaymosWebhookVerifier.FailureReason reason
    ) {
        if (reason == PaymosWebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE) {
            return PROBLEM_PAYLOAD_TOO_LARGE;
        }
        if (reason == PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS) {
            return PROBLEM_FORBIDDEN_ALIAS;
        }
        // Uniform 401 Unauthorized on header/skew/secret/signature failures (zero secret-presence oracle).
        return PROBLEM_UNAUTHORIZED;
    }

    private record CoupledCurrencyAmount(String currency, String amount) {
    }

    private static CoupledCurrencyAmount extractCoupledCurrencyAmount(
            Map<String, Object> payment,
            Map<String, Object> data,
            Map<String, Object> order
    ) {
        String paymentAmount = firstNonBlank(
                PaymosJson.getString(payment, "paid"),
                PaymosJson.getString(payment, "expected"),
                PaymosJson.getString(payment, "net")
        );
        if (paymentAmount != null) {
            String paymentCurrency = normalizeUpper(firstNonBlank(
                    PaymosJson.getString(payment, "currency"),
                    PaymosJson.getString(data, "currency")
            ));
            return new CoupledCurrencyAmount(paymentCurrency, paymentAmount);
        }

        String dataAmount = firstNonBlank(
                PaymosJson.getString(data, "gross"),
                PaymosJson.getString(data, "amount"),
                PaymosJson.getString(data, "net")
        );
        if (dataAmount != null) {
            String dataCurrency = normalizeUpper(PaymosJson.getString(data, "currency"));
            return new CoupledCurrencyAmount(dataCurrency, dataAmount);
        }

        String orderAmount = PaymosJson.getString(order, "amount");
        if (orderAmount != null && !orderAmount.isBlank()) {
            String orderCurrency = normalizeUpper(PaymosJson.getString(order, "currency"));
            return new CoupledCurrencyAmount(orderCurrency, orderAmount);
        }

        String fallbackCurrency = normalizeUpper(firstNonBlank(
                PaymosJson.getString(payment, "currency"),
                PaymosJson.getString(data, "currency"),
                PaymosJson.getString(order, "currency")
        ));
        return new CoupledCurrencyAmount(fallbackCurrency, null);
    }

    private static PaymosWebhookPrincipal buildPrincipal(
            PaymosWebhookVerifier.ParsedEvent parsed,
            long verifiedAt,
            String rawBodySha256,
            int matchedSecretIndex,
            int matchedSignatureIndex,
            boolean duplicate
    ) {
        Map<String, Object> data = parsed.data();
        Map<String, Object> order = PaymosJson.getObject(data, "order");
        Map<String, Object> payment = PaymosJson.getObject(data, "payment");

        String status = normalizeLower(PaymosJson.getString(data, "status"));
        CoupledCurrencyAmount coupled = extractCoupledCurrencyAmount(payment, data, order);

        Long chainId = PaymosJson.getLong(payment, "chain_id");
        if (chainId == null) {
            chainId = PaymosJson.getLong(data, "chain_id");
        }
        if (chainId == null) {
            chainId = PaymosJson.getLong(order, "chain_id");
        }

        String network = normalizeUpper(firstNonBlank(
                PaymosJson.getString(payment, "network"),
                PaymosJson.getString(data, "network"),
                PaymosJson.getString(order, "network")
        ));
        if (network == null && chainId != null) {
            network = PaymosCatalog.networkForChainId(chainId);
        }

        String invoiceId = PaymosJson.getString(data, "invoice_id");
        String withdrawalId = PaymosJson.getString(data, "withdrawal_id");
        String refundId = PaymosJson.getString(data, "refund_id");
        String channelId = firstNonBlank(
                PaymosJson.getString(data, "payment_channel_id"),
                PaymosJson.getString(data, "channel_id")
        );
        String externalOrderId = firstNonBlank(
                PaymosJson.getString(data, "external_order_id"),
                PaymosJson.getString(order, "external_id"),
                PaymosJson.getString(data, "payment_channel_external_id")
        );
        PaymosCatalog.WebhookEventType parsedType =
                PaymosCatalog.WebhookEventType.fromWireValue(parsed.eventType());
        String hostedCheckoutUrl = (parsedType != null && "invoice".equals(parsedType.category()))
                ? firstNonBlank(
                        PaymosJson.getString(data, "hosted_checkout_url"),
                        PaymosJson.getString(data, "payment_url"),
                        PaymosJson.getString(data, "checkout_url")
                )
                : null;
        Long paidLateAt = PaymosJson.getLong(data, "paid_late_at");
        Long completedAt = PaymosJson.getLong(data, "completed_at");

        return new PaymosWebhookPrincipal(
                parsed.eventId(),
                parsed.eventType(),
                parsed.version(),
                parsed.isTest(),
                parsed.occurredAt(),
                verifiedAt,
                parsed.resourceId(),
                invoiceId,
                withdrawalId,
                refundId,
                channelId,
                externalOrderId,
                status,
                coupled.currency(),
                coupled.amount(),
                network,
                chainId,
                hostedCheckoutUrl,
                paidLateAt,
                completedAt,
                rawBodySha256,
                matchedSecretIndex,
                matchedSignatureIndex,
                duplicate
        );
    }

    private static boolean matchesExpectedEnvironment(Boolean isTestFlag, String expected) {
        if ("any".equals(expected)) {
            return true;
        }
        if ("live".equals(expected)) {
            return Boolean.FALSE.equals(isTestFlag);
        }
        if ("sandbox".equals(expected)) {
            return Boolean.TRUE.equals(isTestFlag);
        }
        return false;
    }

    private static String normalizeExpectedEnvironment(String raw) {
        if (raw == null || raw.isBlank()) {
            return "any";
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        if ("any".equals(normalized) || "live".equals(normalized) || "sandbox".equals(normalized)) {
            return normalized;
        }
        throw new IllegalArgumentException(
                "expectedEnvironment must be 'any', 'live', or 'sandbox'.");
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

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }

    private static String normalizeLower(String value) {
        return value == null || value.isBlank() ? null : value.trim().toLowerCase(Locale.ROOT);
    }

    private static String normalizeUpper(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase(Locale.ROOT);
    }

    @Override
    public String toString() {
        return "PaymosWebhookRealm[name=" + getName()
                + ", primarySecret=" + (primarySecretSupplier != null ? "****" : "(not configured)")
                + ", previousSecret=" + (previousSecretSupplier != null ? "****" : "(not configured)")
                + ", toleranceSeconds=" + toleranceSeconds
                + ", maxBodyBytes=" + maxBodyBytes
                + ", expectedEnvironment=" + expectedEnvironment
                + ", replayStore=" + (replayStore != null ? replayStore.getClass().getSimpleName() : "(disabled)")
                + ", rejectDuplicates=" + rejectDuplicates
                + "]";
    }
}
