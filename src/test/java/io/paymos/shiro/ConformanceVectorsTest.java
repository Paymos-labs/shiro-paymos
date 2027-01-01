package io.paymos.shiro;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.subject.Subject;
import org.junit.jupiter.api.Test;

/**
 * Pins and executes ALL 20/20 canonical vectors plus Problem Details, error categories, and
 * invoice wire schemas directly from the byte-identical {@code src/test/resources/contract.json}
 * fixture, both offline and through a real Apache Shiro 2.0.2 {@link DefaultSecurityManager} +
 * {@link PaymosWebhookRealm}.
 */
final class ConformanceVectorsTest {

    private static final String EXPECTED_CONTRACT_SHA256 =
            "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

    private static byte[] loadContractBytes() throws Exception {
        try (InputStream in = ConformanceVectorsTest.class.getResourceAsStream("/contract.json")) {
            assertNotNull(in, "contract.json must exist on test classpath");
            return in.readAllBytes();
        }
    }

    private static Map<String, Object> loadContract() throws Exception {
        String raw = new String(loadContractBytes(), StandardCharsets.UTF_8);
        return PaymosJson.parseObject(raw);
    }

    @Test
    void contractJsonMatchesPinnedSha256() throws Exception {
        byte[] bytes = new String(loadContractBytes(), StandardCharsets.UTF_8)
                .replace("\r\n", "\n")
                .getBytes(StandardCharsets.UTF_8);
        String sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        assertEquals(EXPECTED_CONTRACT_SHA256, sha256);
    }

    @Test
    void passesAllThreeRequestSigningConformanceVectors() throws Exception {
        Map<String, Object> contract = loadContract();
        assertEquals("https://api.paymos.io", PaymosJson.getString(contract, "base_url"));
        assertTrue(PaymosCatalog.USER_AGENT.startsWith(PaymosJson.getString(contract, "user_agent_prefix")));

        Map<String, Object> vectors = PaymosJson.getObject(contract, "vectors");
        assertNotNull(vectors);

        // 1. post_signing
        Map<String, Object> postVec = PaymosJson.getObject(vectors, "post_signing");
        String postBody = PaymosJson.getString(postVec, "body");
        assertEquals(
                PaymosJson.getString(postVec, "body_sha256"),
                PaymosSigner.bodyHash(postBody.getBytes(StandardCharsets.UTF_8))
        );
        String postCanonical = PaymosSigner.stringToSign(
                PaymosJson.getString(postVec, "timestamp"),
                PaymosJson.getString(postVec, "method"),
                PaymosJson.getString(postVec, "path"),
                PaymosJson.getString(postVec, "query"),
                postBody
        );
        String postSig = PaymosSigner.sign(PaymosJson.getString(postVec, "api_secret"), postCanonical);
        assertEquals("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", postSig);
        assertEquals(PaymosJson.getString(postVec, "signature"), postSig);
        String postAuth = PaymosSigner.authorizationHeader(
                PaymosJson.getString(postVec, "api_key"),
                PaymosJson.getString(postVec, "api_secret"),
                PaymosJson.getString(postVec, "timestamp"),
                PaymosJson.getString(postVec, "method"),
                PaymosJson.getString(postVec, "path"),
                PaymosJson.getString(postVec, "query"),
                postBody
        );
        assertEquals(PaymosJson.getString(postVec, "authorization"), postAuth);

        // Verify PaymosMerchantSigner applies identical headers to JDK HttpRequest.Builder
        PaymosMerchantSigner merchantSigner = PaymosMerchantSigner.create(
                PaymosJson.getString(postVec, "api_key"),
                PaymosJson.getString(postVec, "api_secret")
        );
        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                .POST(HttpRequest.BodyPublishers.ofString(postBody, StandardCharsets.UTF_8));
        PaymosSigner.SignedRequest applied = merchantSigner.applyToHttpRequestBuilder(
                reqBuilder,
                PaymosJson.getString(postVec, "method"),
                PaymosJson.getString(postVec, "path"),
                null,
                postBody.getBytes(StandardCharsets.UTF_8),
                Long.parseLong(PaymosJson.getString(postVec, "timestamp"))
        );
        assertEquals(postAuth, applied.authorization());
        HttpRequest builtReq = reqBuilder.build();
        assertEquals(postAuth, builtReq.headers().firstValue("Authorization").orElse(null));
        assertEquals(PaymosJson.getString(postVec, "timestamp"),
                builtReq.headers().firstValue("X-Request-Timestamp").orElse(null));
        assertEquals(PaymosCatalog.USER_AGENT, builtReq.headers().firstValue("User-Agent").orElse(null));
        assertEquals("https://api.paymos.io/v1/invoices", builtReq.uri().toASCIIString());

        // 2. post_empty_body_signing (empty string "", NEVER sha256(""))
        Map<String, Object> emptyVec = PaymosJson.getObject(vectors, "post_empty_body_signing");
        assertEquals("", PaymosSigner.bodyHash(new byte[0]));
        assertEquals("", PaymosJson.getString(emptyVec, "body_sha256"));
        String emptyCanonical = PaymosSigner.stringToSign(
                PaymosJson.getString(emptyVec, "timestamp"),
                PaymosJson.getString(emptyVec, "method"),
                PaymosJson.getString(emptyVec, "path"),
                PaymosJson.getString(emptyVec, "query"),
                ""
        );
        assertTrue(emptyCanonical.endsWith("\n"));
        String emptySig = PaymosSigner.sign(PaymosJson.getString(emptyVec, "api_secret"), emptyCanonical);
        assertEquals("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", emptySig);
        assertEquals(PaymosJson.getString(emptyVec, "signature"), emptySig);
        String emptyAuth = PaymosSigner.authorizationHeader(
                PaymosJson.getString(emptyVec, "api_key"),
                PaymosJson.getString(emptyVec, "api_secret"),
                PaymosJson.getString(emptyVec, "timestamp"),
                PaymosJson.getString(emptyVec, "method"),
                PaymosJson.getString(emptyVec, "path"),
                PaymosJson.getString(emptyVec, "query"),
                ""
        );
        assertEquals(PaymosJson.getString(emptyVec, "authorization"), emptyAuth);

        // 3. get_query_signing (RFC 3986 encode-before-sort with repeated values)
        Map<String, Object> getVec = PaymosJson.getObject(vectors, "get_query_signing");
        String builtQuery = PaymosSigner.buildQuery(Map.of(
                "status", List.of("paid_over", "paid"),
                "project_id", "prj/a",
                "limit", 50
        ));
        assertEquals(PaymosJson.getString(getVec, "query"), builtQuery);
        String getCanonical = PaymosSigner.stringToSign(
                PaymosJson.getString(getVec, "timestamp"),
                PaymosJson.getString(getVec, "method"),
                PaymosJson.getString(getVec, "path"),
                builtQuery,
                ""
        );
        String getSig = PaymosSigner.sign(PaymosJson.getString(getVec, "api_secret"), getCanonical);
        assertEquals("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", getSig);
        assertEquals(PaymosJson.getString(getVec, "signature"), getSig);
    }

    @Test
    void passesWebhookAndAllSixteenTonWebhookVectorsThroughRealShiroRealm() throws Exception {
        Map<String, Object> contract = loadContract();
        Map<String, Object> vectors = PaymosJson.getObject(contract, "vectors");

        // 4. Primary webhook conformance vector (multi-v1 rotation header)
        Map<String, Object> wh = PaymosJson.getObject(vectors, "webhook");
        String whSecret = PaymosJson.getString(wh, "secret");
        String expectedSig = PaymosJson.getString(wh, "signature");
        assertEquals("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", expectedSig);

        Map<String, Object> ton = PaymosJson.getObject(vectors, "ton_webhooks");
        String tonSecret = PaymosJson.getString(ton, "secret");
        Long tonNow = PaymosJson.getLong(ton, "now");
        List<Object> tonVectors = PaymosJson.getArray(ton, "vectors");
        assertNotNull(tonVectors);
        assertEquals(16, tonVectors.size());

        // Wire a real Apache Shiro 2.0.2 DefaultSecurityManager with dual-secret rotation
        PaymosWebhookRealm realm = PaymosWebhookRealm.withSecret(tonSecret);
        realm.setPreviousWebhookSecret(whSecret);
        realm.setToleranceSeconds(300L);
        DefaultSecurityManager securityManager = new DefaultSecurityManager(realm);

        try {
            // Authenticate primary contract webhook vector via Shiro Subject
            PaymosWebhookAuthenticationToken primaryToken = new PaymosWebhookAuthenticationToken(
                    PaymosJson.getString(wh, "raw_body").getBytes(StandardCharsets.UTF_8),
                    PaymosJson.getString(wh, "header"),
                    "203.0.113.10",
                    null,
                    PaymosJson.getLong(wh, "now")
            );
            Subject primarySubject = new Subject.Builder(securityManager).sessionCreationEnabled(false).buildSubject();
            primarySubject.login(primaryToken);
            assertTrue(primarySubject.isAuthenticated());
            PaymosWebhookPrincipal primaryPrincipal =
                    primarySubject.getPrincipals().oneByType(PaymosWebhookPrincipal.class);
            assertNotNull(primaryPrincipal);
            assertEquals("evt_123", primaryPrincipal.eventId());
            assertEquals("invoice.paid", primaryPrincipal.eventType());
            assertEquals(1, primaryPrincipal.matchedSecretIndex());
            assertEquals(1, primaryPrincipal.matchedSignatureIndex());
            assertTrue(primarySubject.hasRole("paymos:webhook"));
            assertTrue(primarySubject.hasRole("paymos:env:live"));
            assertTrue(primarySubject.isPermitted("paymos:event:invoice:paid"));
            assertTrue(primarySubject.isPermitted("paymos:env:live:invoice:paid"));
            assertFalse(primarySubject.isPermitted("paymos:event:invoice:expired"));

            // 5..20. Authenticate ALL 16 TON webhook conformance vectors through Shiro
            for (Object item : tonVectors) {
                @SuppressWarnings("unchecked")
                Map<String, Object> vec = (Map<String, Object>) item;
                String name = PaymosJson.getString(vec, "name");
                String header = PaymosJson.getString(vec, "header");
                String rawBody = PaymosJson.getString(vec, "raw_body");

                PaymosWebhookVerifier.VerificationResult res = PaymosWebhookVerifier.verify(
                        tonSecret,
                        null,
                        header,
                        rawBody,
                        tonNow,
                        300L
                );
                assertTrue(res.valid(), "TON vector failed: " + name + " -> " + res.message());
                assertNotNull(res.event(), "TON vector missing event: " + name);
                assertEquals(PaymosJson.getString(vec, "event_id"), res.event().eventId(), name);
                assertEquals(PaymosJson.getString(vec, "event_type"), res.event().eventType(), name);
                assertEquals(PaymosJson.getLong(vec, "version").intValue(), res.event().version(), name);
                assertTrue(PaymosWebhookVerifier.validateDomainInvariants(res.event()).valid(), name);

                List<Object> expects = PaymosJson.getArray(vec, "expect");
                for (Object expItem : expects) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> exp = (Map<String, Object>) expItem;
                    List<Object> pathList = PaymosJson.getArray(exp, "path");
                    String[] segments = pathList.stream().map(String::valueOf).toArray(String[]::new);
                    Object actual = PaymosJson.getPath(res.event().data(), segments);
                    assertEquals(exp.get("value"), actual, "Mismatch in " + name + " at " + pathList);
                }

                PaymosWebhookAuthenticationToken tonToken = new PaymosWebhookAuthenticationToken(
                        rawBody.getBytes(StandardCharsets.UTF_8),
                        header,
                        "203.0.113.11",
                        "live",
                        tonNow
                );
                Subject subject = new Subject.Builder(securityManager).sessionCreationEnabled(false).buildSubject();
                subject.login(tonToken);
                assertTrue(subject.isAuthenticated(), name);
                PaymosWebhookPrincipal principal = subject.getPrincipals().oneByType(PaymosWebhookPrincipal.class);
                assertNotNull(principal, name);
                assertEquals("TON", principal.network(), name);
                assertEquals("USDT", principal.currency(), name);
                assertEquals("10.50", principal.amount(), name);
                assertFalse(principal.isTest(), name);
                assertEquals("live", principal.environment(), name);
                String expectedPerm = "paymos:event:" + principal.eventType().replace('.', ':');
                assertTrue(subject.isPermitted(expectedPerm), "Missing permission " + expectedPerm + " on " + name);
                assertTrue(subject.hasRole("paymos:env:live"), name);
            }
        } finally {
            securityManager.destroy();
        }
    }

    @Test
    void passesProblemDetailsFlatAndMultiContractVectors() throws Exception {
        Map<String, Object> contract = loadContract();
        Map<String, Object> vectors = PaymosJson.getObject(contract, "vectors");
        Map<String, Object> pd = PaymosJson.getObject(vectors, "problem_details");

        // Flat Problem Details
        String flatJson = PaymosJson.stringify(PaymosJson.getObject(pd, "flat"));
        Optional<PaymosProblemDetails> flatOpt = PaymosProblemDetails.parseStrict(flatJson, 409);
        assertTrue(flatOpt.isPresent());
        PaymosProblemDetails flat = flatOpt.get();
        assertEquals("about:blank", flat.type());
        assertEquals("Conflict", flat.title());
        assertEquals(409, flat.status());
        assertEquals("Conflict.", flat.detail());
        assertEquals("conflict", flat.code());
        assertEquals("client_request_id", flat.field());
        assertTrue(flat.errors().isEmpty());

        // Multi-error Problem Details — top-level detail/code/field stay independent of field errors
        String multiJson = PaymosJson.stringify(PaymosJson.getObject(pd, "multi"));
        Optional<PaymosProblemDetails> multiOpt = PaymosProblemDetails.parseStrict(multiJson, 400);
        assertTrue(multiOpt.isPresent());
        PaymosProblemDetails multi = multiOpt.get();
        assertEquals(400, multi.status());
        assertEquals("validation_failed", multi.code());
        assertEquals("Validation failed.", multi.detail());
        assertNull(multi.field());
        assertEquals(1, multi.errors().size());
        PaymosProblemDetails.FieldError firstErr = multi.errors().iterator().next();
        assertEquals("field_required", firstErr.code());
        assertEquals("address", firstErr.field());
        assertEquals("Required.", firstErr.message());

        // Verify contract HTTP error categories match PaymosCatalog
        Map<String, Object> errCats = PaymosJson.getObject(contract, "errors");
        for (Map.Entry<String, Object> entry : errCats.entrySet()) {
            int code = Integer.parseInt(entry.getKey());
            assertEquals(entry.getValue(), PaymosCatalog.httpErrorCategory(code));
        }

        // Verify invoice response URLs in contract.json pass Hosted Checkout allowlist bound to invoice_id
        Map<String, Object> invVectors = PaymosJson.getObject(vectors, "invoices");
        for (String key : List.of("create_single_product", "create_multi_product", "legacy_without_products", "null_products")) {
            Map<String, Object> resp = PaymosJson.getObject(PaymosJson.getObject(invVectors, key), "response");
            String invId = PaymosJson.getString(resp, "invoice_id");
            String payUrl = PaymosJson.getString(resp, "payment_url");
            assertEquals(payUrl, PaymosCheckoutUrl.validateBoundToInvoice(payUrl, invId).toASCIIString());
        }
        assertFalse(PaymosCheckoutUrl.isValid("https://" + "paymos.io" + "/i/inv_1"));
    }
}
