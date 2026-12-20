package io.paymos.shiro;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.authc.credential.AllowAllCredentialsMatcher;
import org.apache.shiro.authc.credential.SimpleCredentialsMatcher;
import org.apache.shiro.authz.AuthorizationInfo;
import org.apache.shiro.authz.SimpleAuthorizationInfo;
import org.apache.shiro.authz.UnauthenticatedException;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.realm.AuthorizingRealm;
import org.apache.shiro.session.Session;
import org.apache.shiro.session.mgt.DefaultSessionKey;
import org.apache.shiro.subject.PrincipalCollection;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.subject.support.DefaultSubjectContext;
import org.apache.shiro.subject.support.SubjectThreadState;
import org.apache.shiro.util.ThreadContext;
import org.apache.shiro.web.mgt.DefaultWebSecurityManager;
import org.apache.shiro.web.servlet.ShiroHttpServletRequest;
import org.apache.shiro.web.session.mgt.DefaultWebSessionManager;
import org.apache.shiro.web.subject.WebSubject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * End-to-end integration tests exercising real Apache Shiro 2.0.2 ({@link DefaultSecurityManager},
 * {@link PaymosWebhookRealm}, {@link PaymosWebhookAuthenticatingFilter}, {@link Subject},
 * {@link InMemoryPaymosEventReplayStore}, and {@link CachedBodyHttpServletRequest}) against
 * realistic Paymos webhooks, attack vectors, replay deduplication, rollback semantics, and
 * RFC 9457 Problem Details enforcement.
 */
final class PaymosShiroIntegrationE2ETest {

    private static final long FIXED_NOW = 1_700_000_000L;
    private static final String PRIMARY_SECRET = String.join("_", "whsec", "shiro", "primary", "9999");
    private static final String PREVIOUS_SECRET = String.join("_", "whsec", "shiro", "previous", "1111");
    private static final String ALIAS_PREFIX = "X-" + "Pay" + "mos-";

    private DefaultSecurityManager activeSecurityManager;

    @AfterEach
    void tearDownShiro() {
        ThreadContext.unbindSubject();
        ThreadContext.unbindSecurityManager();
        if (activeSecurityManager != null) {
            activeSecurityManager.destroy();
            activeSecurityManager = null;
        }
    }

    private PaymosWebhookRealm createAndBindRealm(PaymosEventReplayStore replayStore) {
        PaymosWebhookRealm realm = new PaymosWebhookRealm(() -> PRIMARY_SECRET, () -> PREVIOUS_SECRET);
        realm.setToleranceSeconds(300L);
        realm.setClockSeconds(() -> FIXED_NOW);
        realm.setReplayStore(replayStore);
        activeSecurityManager = new DefaultSecurityManager(realm);
        SecurityUtils.setSecurityManager(activeSecurityManager);
        return realm;
    }

    private static String invoicePaidJson(String eventId, boolean isTest, long occurredAt) {
        return "{"
                + "\"event_id\":\"" + eventId + "\","
                + "\"event_type\":\"invoice.paid\","
                + "\"version\":1,"
                + "\"occurred_at\":" + occurredAt + ","
                + "\"data\":{"
                + "\"invoice_id\":\"inv_shiro_100\","
                + "\"external_order_id\":\"ord-100\","
                + "\"status\":\"paid\","
                + "\"is_test\":" + isTest + ","
                + "\"hosted_checkout_url\":\"https://checkout.paymos.io/invoice/inv_shiro_100\","
                + "\"order\":{\"amount\":\"125.50\",\"currency\":\"USD\"},"
                + "\"payment\":{\"paid\":\"125.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"chain_id\":-239,\"applied_fee_percent\":1.0,\"customer_fee_percent\":0}"
                + "}"
                + "}";
    }

    @Test
    void authenticatesFilterChainExposesRolesPermissionsReplaysBodyAndNeverCreatesSession() throws Exception {
        InMemoryPaymosEventReplayStore replayStore = new InMemoryPaymosEventReplayStore(100, 3600L, () -> FIXED_NOW);
        createAndBindRealm(replayStore);

        PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();
        String json = invoicePaidJson("evt_live_001", false, FIXED_NOW);
        byte[] bodyBytes = json.getBytes(StandardCharsets.UTF_8);
        String sigHeader = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, bodyBytes, FIXED_NOW);

        MockRequest req = new MockRequest("POST", bodyBytes)
                .addHeader("Content-Type", "application/json; charset=utf-8")
                .addHeader("Content-Length", Integer.toString(bodyBytes.length))
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, sigHeader);
        MockResponse resp = new MockResponse();

        AtomicBoolean downstreamInvoked = new AtomicBoolean(false);
        AtomicReference<PaymosWebhookPrincipal> seenPrincipal = new AtomicReference<>();
        AtomicReference<String> streamRead = new AtomicReference<>();
        AtomicReference<String> readerRead = new AtomicReference<>();

        FilterChain chain = (servletReq, servletResp) -> {
            downstreamInvoked.set(true);
            HttpServletRequest httpReq = (HttpServletRequest) servletReq;
            assertTrue(httpReq instanceof CachedBodyHttpServletRequest);

            // Downstream controller can re-read BOTH getInputStream() AND getReader()!
            streamRead.set(new String(httpReq.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
            StringBuilder readerBuf = new StringBuilder();
            try (BufferedReader br = httpReq.getReader()) {
                String line;
                while ((line = br.readLine()) != null) {
                    readerBuf.append(line);
                }
            }
            readerRead.set(readerBuf.toString());

            // Verify Subject roles & least-privilege wildcard permissions inside downstream handler
            Subject subject = SecurityUtils.getSubject();
            assertTrue(subject.isAuthenticated());
            assertTrue(subject.hasRole("paymos:webhook"));
            assertTrue(subject.hasRole("paymos:env:live"));
            assertFalse(subject.hasRole("paymos:env:sandbox"));
            assertTrue(subject.isPermitted("paymos:event:invoice:paid"));
            assertTrue(subject.isPermitted("paymos:env:live:invoice:paid"));
            assertTrue(subject.isPermitted("paymos:category:invoice"));
            assertFalse(subject.isPermitted("paymos:event:invoice:expired"));
            assertFalse(subject.isPermitted("paymos:env:sandbox:invoice:paid"));
            assertFalse(subject.isPermitted("paymos:event:withdrawal:completed"));
            subject.checkPermission("paymos:event:invoice:paid");
            subject.checkRole("paymos:env:live");

            PaymosWebhookPrincipal attrPrincipal =
                    (PaymosWebhookPrincipal) httpReq.getAttribute(PaymosWebhookAuthenticatingFilter.REQUEST_ATTRIBUTE_PRINCIPAL);
            PaymosWebhookPrincipal subjectPrincipal =
                    subject.getPrincipals().oneByType(PaymosWebhookPrincipal.class);
            assertEquals(subjectPrincipal, attrPrincipal);
            seenPrincipal.set(attrPrincipal);

            byte[] attrRaw = (byte[]) httpReq.getAttribute(PaymosWebhookAuthenticatingFilter.REQUEST_ATTRIBUTE_RAW_BODY);
            assertArrayEquals(bodyBytes, attrRaw);
            ((HttpServletResponse) servletResp).setStatus(200);
        };

        filter.doFilter(req.proxy(), resp.proxy(), chain);

        assertTrue(downstreamInvoked.get());
        assertEquals(200, resp.status);
        assertEquals(json, streamRead.get());
        assertEquals(json, readerRead.get());
        assertEquals(Boolean.FALSE, req.attributes.get(DefaultSubjectContext.SESSION_CREATION_ENABLED));
        assertFalse(req.sessionRequested.get(), "Webhook authentication must NEVER create an HTTP session");

        PaymosWebhookPrincipal p = seenPrincipal.get();
        assertNotNull(p);
        assertEquals("evt_live_001", p.eventId());
        assertEquals("invoice.paid", p.eventType());
        assertEquals("live", p.environment());
        assertEquals("inv_shiro_100", p.invoiceId());
        assertEquals("USDT", p.currency());
        assertEquals("125.50", p.amount());
        assertEquals("TON", p.network());
        assertEquals(Long.valueOf(-239L), p.chainId());
        assertEquals("https://checkout.paymos.io/invoice/inv_shiro_100", p.hostedCheckoutUrl());
        assertEquals(0, p.matchedSecretIndex());
        assertFalse(p.isDuplicate());

        // Verify PaymosWebhookPrincipal Java serialization round-trip
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            oos.writeObject(p);
        }
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()))) {
            PaymosWebhookPrincipal restored = (PaymosWebhookPrincipal) ois.readObject();
            assertEquals(p, restored);
        }
    }

    @Test
    void enforcesBounded413BeforeBufferingOnDeclaredContentLengthAndHostileStreaming() throws Exception {
        createAndBindRealm(null);
        PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();
        filter.setMaxBodyBytes(1024);

        // Case A: Declared Content-Length > maxBodyBytes rejects 413 BEFORE touching getInputStream()!
        MockRequest declaredTooLarge = new MockRequest("POST", new byte[0])
                .failOnGetInputStream()
                .addHeader("Content-Type", "application/json")
                .addHeader("Content-Length", "2048")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, "t=" + FIXED_NOW + ",v1=" + "a".repeat(64));
        MockResponse respA = new MockResponse();
        AtomicBoolean chainCalledA = new AtomicBoolean(false);
        filter.doFilter(declaredTooLarge.proxy(), respA.proxy(), (r, s) -> chainCalledA.set(true));

        assertFalse(chainCalledA.get());
        assertEquals(413, respA.status);
        assertProblemResponseHeaders(respA, 413, "payload_too_large");

        // Case B: Streaming chunked body > maxBodyBytes aborts early without reading unbounded 10 MiB body
        AtomicLong bytesReadFromHostileStream = new AtomicLong(0);
        ServletInputStream tenMegStream = new ServletInputStream() {
            private long remaining = 10L * 1024 * 1024;

            @Override
            public int read() {
                if (remaining <= 0) {
                    return -1;
                }
                remaining--;
                bytesReadFromHostileStream.incrementAndGet();
                return 'a';
            }

            @Override
            public int read(byte[] b, int off, int len) {
                if (remaining <= 0) {
                    return -1;
                }
                int n = (int) Math.min(len, Math.min(remaining, 4096));
                for (int i = 0; i < n; i++) {
                    b[off + i] = 'a';
                }
                remaining -= n;
                bytesReadFromHostileStream.addAndGet(n);
                return n;
            }

            @Override
            public boolean isFinished() {
                return remaining <= 0;
            }

            @Override
            public boolean isReady() {
                return true;
            }

            @Override
            public void setReadListener(ReadListener readListener) {
                throw new UnsupportedOperationException();
            }
        };

        MockRequest streamingTooLarge = new MockRequest("POST", tenMegStream)
                .addHeader("Content-Type", "application/json")
                .addHeader("Transfer-Encoding", "chunked")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, "t=" + FIXED_NOW + ",v1=" + "b".repeat(64));
        MockResponse respB = new MockResponse();
        filter.doFilter(streamingTooLarge.proxy(), respB.proxy(), (r, s) -> fail("Must not invoke chain"));

        assertEquals(413, respB.status);
        assertProblemResponseHeaders(respB, 413, "payload_too_large");
        assertTrue(bytesReadFromHostileStream.get() <= 8192L,
                "Streaming body cap read too many bytes: " + bytesReadFromHostileStream.get());
    }

    @Test
    void rejectsMethodOverrideBadMediaTypesDuplicateHeadersAliasesAndReplayWithRfc9457() throws Exception {
        InMemoryPaymosEventReplayStore replayStore = new InMemoryPaymosEventReplayStore(100, 3600L, () -> FIXED_NOW);
        createAndBindRealm(replayStore);
        PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();

        byte[] body = invoicePaidJson("evt_reject_01", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String validSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, body, FIXED_NOW);

        // 1. GET -> 405 + Allow: POST
        MockResponse respGet = new MockResponse();
        filter.doFilter(new MockRequest("GET", body).proxy(), respGet.proxy(), (r, s) -> fail());
        assertEquals(405, respGet.status);
        assertEquals("POST", respGet.headers.get("allow"));
        assertProblemResponseHeaders(respGet, 405, "method_not_allowed");

        // 2. X-HTTP-Method-Override -> 405
        MockRequest overrideReq = new MockRequest("POST", body)
                .addHeader("X-HTTP-Method-Override", "PUT")
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse respOverride = new MockResponse();
        filter.doFilter(overrideReq.proxy(), respOverride.proxy(), (r, s) -> fail());
        assertEquals(405, respOverride.status);

        // 3. Non-JSON Content-Type -> 415
        MockRequest textReq = new MockRequest("POST", body)
                .addHeader("Content-Type", "text/plain")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse respText = new MockResponse();
        filter.doFilter(textReq.proxy(), respText.proxy(), (r, s) -> fail());
        assertEquals(415, respText.status);
        assertProblemResponseHeaders(respText, 415, "unsupported_media_type");

        // 4. Non-identity Content-Encoding -> 415
        MockRequest gzipReq = new MockRequest("POST", body)
                .addHeader("Content-Type", "application/json")
                .addHeader("Content-Encoding", "gzip")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse respGzip = new MockResponse();
        filter.doFilter(gzipReq.proxy(), respGzip.proxy(), (r, s) -> fail());
        assertEquals(415, respGzip.status);

        // 5. Duplicate X-Webhook-Signature -> 400
        MockRequest dupSigReq = new MockRequest("POST", body)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig)
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse respDupSig = new MockResponse();
        filter.doFilter(dupSigReq.proxy(), respDupSig.proxy(), (r, s) -> fail());
        assertEquals(400, respDupSig.status);
        assertProblemResponseHeaders(respDupSig, 400, "duplicate_signature_header");

        // 6. Forbidden signature alias -> 400
        MockRequest aliasReq = new MockRequest("POST", body)
                .addHeader("Content-Type", "application/json")
                .addHeader(ALIAS_PREFIX + "Signature", validSig)
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse respAlias = new MockResponse();
        filter.doFilter(aliasReq.proxy(), respAlias.proxy(), (r, s) -> fail());
        assertEquals(400, respAlias.status);
        assertProblemResponseHeaders(respAlias, 400, "forbidden_header_alias");

        // 7. Missing X-Webhook-Signature -> 401
        MockRequest missingSigReq = new MockRequest("POST", body)
                .addHeader("Content-Type", "application/json");
        MockResponse respMissing = new MockResponse();
        filter.doFilter(missingSigReq.proxy(), respMissing.proxy(), (r, s) -> fail());
        assertEquals(401, respMissing.status);
        assertProblemResponseHeaders(respMissing, 401, "invalid_signature");

        // 8. Replay protection: first succeeds (200), second fails (409 Conflict), sandbox same event_id succeeds (200)!
        MockRequest liveFirst = new MockRequest("POST", body)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse respLiveFirst = new MockResponse();
        filter.doFilter(liveFirst.proxy(), respLiveFirst.proxy(), (r, s) -> ((HttpServletResponse) s).setStatus(200));
        assertEquals(200, respLiveFirst.status);

        MockRequest liveReplay = new MockRequest("POST", body)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse respLiveReplay = new MockResponse();
        filter.doFilter(liveReplay.proxy(), respLiveReplay.proxy(), (r, s) -> fail("Replay must be rejected"));
        assertEquals(409, respLiveReplay.status);
        assertProblemResponseHeaders(respLiveReplay, 409, "duplicate_event");

        // Sandbox event with IDENTICAL event_id must NOT be suppressed by live:<event_id>
        byte[] sandboxBody = invoicePaidJson("evt_reject_01", true, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String sandboxSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, sandboxBody, FIXED_NOW);
        MockRequest sandboxReq = new MockRequest("POST", sandboxBody)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, sandboxSig);
        MockResponse respSandbox = new MockResponse();
        filter.doFilter(sandboxReq.proxy(), respSandbox.proxy(), (r, s) -> ((HttpServletResponse) s).setStatus(200));
        assertEquals(200, respSandbox.status);

        // 9. Rollback replay lease on downstream 500 or ServletException so genuine Paymos retries succeed!
        byte[] retryBody = invoicePaidJson("evt_retry_rollback", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String retrySig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, retryBody, FIXED_NOW);

        MockRequest fail500Req = new MockRequest("POST", retryBody)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, retrySig);
        MockResponse fail500Resp = new MockResponse();
        filter.doFilter(fail500Req.proxy(), fail500Resp.proxy(), (r, s) -> ((HttpServletResponse) s).setStatus(500));
        assertEquals(500, fail500Resp.status);
        assertFalse(replayStore.contains("live:evt_retry_rollback"));

        MockRequest failExReq = new MockRequest("POST", retryBody)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, retrySig);
        assertThrows(ServletException.class, () -> filter.doFilter(failExReq.proxy(), new MockResponse().proxy(), (r, s) -> {
            throw new ServletException("transient downstream error");
        }));
        assertFalse(replayStore.contains("live:evt_retry_rollback"));

        // Retry now succeeds cleanly!
        MockRequest retryOkReq = new MockRequest("POST", retryBody)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, retrySig);
        MockResponse retryOkResp = new MockResponse();
        filter.doFilter(retryOkReq.proxy(), retryOkResp.proxy(), (r, s) -> ((HttpServletResponse) s).setStatus(200));
        assertEquals(200, retryOkResp.status);
        assertTrue(replayStore.contains("live:evt_retry_rollback"));
    }

    @Test
    void enforcesDualSecretRotationEnvironmentPinningPaidLateAndNetworkInvariants() throws Exception {
        PaymosWebhookRealm realm = createAndBindRealm(null);
        PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();

        // 1. Dual-secret rotation: signature created with PREVIOUS_SECRET succeeds (matchedSecretIndex == 1)
        byte[] rotatedBody = invoicePaidJson("evt_rotated_01", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String rotatedSig = PaymosWebhookVerifier.generateRotatedHeader(
                PREVIOUS_SECRET, PRIMARY_SECRET, rotatedBody, FIXED_NOW);
        MockRequest rotReq = new MockRequest("POST", rotatedBody)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, rotatedSig);
        AtomicReference<PaymosWebhookPrincipal> rotPrincipal = new AtomicReference<>();
        MockResponse rotResp = new MockResponse();
        filter.doFilter(rotReq.proxy(), rotResp.proxy(), (r, s) -> {
            rotPrincipal.set((PaymosWebhookPrincipal) r.getAttribute(PaymosWebhookAuthenticatingFilter.REQUEST_ATTRIBUTE_PRINCIPAL));
            ((HttpServletResponse) s).setStatus(200);
        });
        assertEquals(200, rotResp.status);
        assertEquals(0, rotPrincipal.get().matchedSecretIndex());
        assertEquals(1, rotPrincipal.get().matchedSignatureIndex());

        // 2. Payment Channel confirmed event -> sandbox role + payment_channel:deposit:confirmed permission
        String pcJson = "{"
                + "\"event_id\":\"evt_pc_01\","
                + "\"event_type\":\"payment_channel.deposit.confirmed\","
                + "\"version\":1,"
                + "\"occurred_at\":" + FIXED_NOW + ","
                + "\"data\":{"
                + "\"payment_channel_id\":\"pch_99\","
                + "\"status\":\"confirmed\","
                + "\"is_test\":true,"
                + "\"currency\":\"USDC\","
                + "\"amount\":\"42.125000\","
                + "\"network\":\"SOL\","
                + "\"chain_id\":-2"
                + "}"
                + "}";
        byte[] pcBytes = pcJson.getBytes(StandardCharsets.UTF_8);
        String pcSig = PaymosWebhookVerifier.generateHeader(PREVIOUS_SECRET, pcBytes, FIXED_NOW);
        MockRequest pcReq = new MockRequest("POST", pcBytes)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, pcSig);
        MockResponse pcResp = new MockResponse();
        filter.doFilter(pcReq.proxy(), pcResp.proxy(), (r, s) -> {
            Subject sub = SecurityUtils.getSubject();
            assertTrue(sub.hasRole("paymos:env:sandbox"));
            assertFalse(sub.hasRole("paymos:env:live"));
            assertTrue(sub.isPermitted("paymos:event:payment_channel:deposit:confirmed"));
            assertTrue(sub.isPermitted("paymos:env:sandbox:payment_channel:deposit:confirmed"));
            assertTrue(sub.isPermitted("paymos:category:payment_channel"));
            PaymosWebhookPrincipal p = sub.getPrincipals().oneByType(PaymosWebhookPrincipal.class);
            assertEquals("pch_99", p.channelId());
            assertEquals("SOL", p.network());
            assertEquals(Long.valueOf(-2L), p.chainId());
            assertEquals(1, p.matchedSecretIndex());
            ((HttpServletResponse) s).setStatus(200);
        });
        assertEquals(200, pcResp.status);

        // 3. invoice.paid_late MUST preserve expired/underpaid + paid_late_at > 0
        String validPaidLate = "{"
                + "\"event_id\":\"evt_late_ok\","
                + "\"event_type\":\"invoice.paid_late\","
                + "\"version\":1,"
                + "\"occurred_at\":" + FIXED_NOW + ","
                + "\"data\":{"
                + "\"invoice_id\":\"inv_late_1\","
                + "\"status\":\"expired\","
                + "\"paid_late_at\":" + (FIXED_NOW - 10) + ","
                + "\"is_test\":false,"
                + "\"payment\":{\"paid\":\"50.00\",\"currency\":\"USDT\",\"network\":\"NEAR\",\"chain_id\":-15}"
                + "}"
                + "}";
        byte[] validLateBytes = validPaidLate.getBytes(StandardCharsets.UTF_8);
        MockResponse lateOkResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", validLateBytes)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER,
                                PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, validLateBytes, FIXED_NOW))
                        .proxy(),
                lateOkResp.proxy(),
                (r, s) -> {
                    PaymosWebhookPrincipal p = SecurityUtils.getSubject().getPrincipals().oneByType(PaymosWebhookPrincipal.class);
                    assertEquals("expired", p.status());
                    assertEquals(Long.valueOf(FIXED_NOW - 10), p.paidLateAt());
                    assertEquals("NEAR", p.network());
                    assertEquals(Long.valueOf(-15L), p.chainId());
                    ((HttpServletResponse) s).setStatus(200);
                }
        );
        assertEquals(200, lateOkResp.status);

        // Invalid invoice.paid_late with status="paid" -> rejected with 400 invalid_paid_late_state
        String badPaidLate = validPaidLate.replace("\"status\":\"expired\"", "\"status\":\"paid\"");
        byte[] badLateBytes = badPaidLate.getBytes(StandardCharsets.UTF_8);
        MockResponse badLateResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", badLateBytes)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER,
                                PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, badLateBytes, FIXED_NOW))
                        .proxy(),
                badLateResp.proxy(),
                (r, s) -> fail("Invalid paid_late must be rejected")
        );
        assertEquals(400, badLateResp.status);
        assertProblemResponseHeaders(badLateResp, 400, "invalid_paid_late_state");

        // 4. Withdrawal rejecting deposit-only SUI (-21) -> 400 deposit_only_network
        String badWithdrawal = "{"
                + "\"event_id\":\"evt_wd_sui\","
                + "\"event_type\":\"withdrawal.completed\","
                + "\"version\":1,"
                + "\"occurred_at\":" + FIXED_NOW + ","
                + "\"data\":{"
                + "\"withdrawal_id\":\"wd_1\","
                + "\"status\":\"completed\","
                + "\"is_test\":false,"
                + "\"currency\":\"USDC\","
                + "\"amount\":\"10.00\","
                + "\"network\":\"SUI\","
                + "\"chain_id\":-21"
                + "}"
                + "}";
        byte[] badWdBytes = badWithdrawal.getBytes(StandardCharsets.UTF_8);
        MockResponse badWdResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", badWdBytes)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER,
                                PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, badWdBytes, FIXED_NOW))
                        .proxy(),
                badWdResp.proxy(),
                (r, s) -> fail("Deposit-only network SUI on withdrawal must be rejected")
        );
        assertEquals(400, badWdResp.status);
        assertProblemResponseHeaders(badWdResp, 400, "deposit_only_network");

        // 5. Environment pinning: live-only realm rejects sandbox event with 400 environment_mismatch
        realm.setExpectedEnvironment("live");
        MockResponse envMismatchResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", pcBytes)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, pcSig)
                        .proxy(),
                envMismatchResp.proxy(),
                (r, s) -> fail("Sandbox event must be rejected by live-only realm")
        );
        assertEquals(400, envMismatchResp.status);
        assertProblemResponseHeaders(envMismatchResp, 400, "environment_mismatch");
    }

    @Test
    void enforcesConstantWorkDummyHmacNeverAcceptsDummyKeyAndHardensShiroRealm() throws Exception {
        // 1. Missing secret runs constant-work dummy HMAC and NEVER accepts signature forged with non-whsec_ timing pad!
        byte[] body = invoicePaidJson("evt_dummy_test", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec("paymos-constant-work-timing-pad-00".getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        mac.update((FIXED_NOW + ".").getBytes(StandardCharsets.US_ASCII));
        mac.update(body);
        String dummyForgedHeader = "t=" + FIXED_NOW + ",v1=" + HexFormat.of().formatHex(mac.doFinal());

        PaymosWebhookVerifier.VerificationResult dummyRes = PaymosWebhookVerifier.verify(
                List.of(), dummyForgedHeader, body, FIXED_NOW, 300L, 1_048_576);
        assertFalse(dummyRes.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_SECRET, dummyRes.reason());

        // Through Shiro filter with unconfigured realm -> uniform 401 Unauthorized (zero secret-presence oracle!)
        PaymosWebhookRealm unconfiguredRealm = new PaymosWebhookRealm();
        unconfiguredRealm.setClockSeconds(() -> FIXED_NOW);
        activeSecurityManager = new DefaultSecurityManager(unconfiguredRealm);
        SecurityUtils.setSecurityManager(activeSecurityManager);

        PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();
        MockResponse unconfResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", body)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, dummyForgedHeader)
                        .proxy(),
                unconfResp.proxy(),
                (r, s) -> fail("Unconfigured realm must fail closed")
        );
        assertEquals(401, unconfResp.status);
        assertProblemResponseHeaders(unconfResp, 401, "invalid_signature");

        // 2. Realm hardening: cannot enable auth/authz caching (L-1) or replace ProofCredentialsMatcher
        assertThrows(IllegalStateException.class, () -> unconfiguredRealm.setAuthenticationCachingEnabled(true));
        assertThrows(IllegalStateException.class, () -> unconfiguredRealm.setAuthorizationCachingEnabled(true));
        assertThrows(UnsupportedOperationException.class,
                () -> unconfiguredRealm.setCredentialsMatcher(new AllowAllCredentialsMatcher()));
        assertThrows(UnsupportedOperationException.class,
                () -> unconfiguredRealm.setCredentialsMatcher(new SimpleCredentialsMatcher()));

        // 3. Forged SimpleAuthenticationInfo with plaintext credentials fails ProofCredentialsMatcher
        PaymosWebhookAuthenticationToken token = new PaymosWebhookAuthenticationToken(body, dummyForgedHeader, "127.0.0.1");
        AuthenticationInfo forgedInfo = new SimpleAuthenticationInfo("forged", token.getCredentials(), "forged");
        assertFalse(unconfiguredRealm.getCredentialsMatcher().doCredentialsMatch(token, forgedInfo));

        // 4. Token & Realm toString / getPrincipal / getCredentials never leak raw secrets or v1 signatures
        PaymosWebhookRealm configured = PaymosWebhookRealm.withSecret(PRIMARY_SECRET);
        configured.setPreviousWebhookSecret(PREVIOUS_SECRET);
        String realSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, body, FIXED_NOW);
        PaymosWebhookAuthenticationToken realToken = new PaymosWebhookAuthenticationToken(body, realSig, "10.0.0.1");
        String v1Hex = realSig.substring(realSig.indexOf("v1=") + 3);

        assertFalse(configured.toString().contains(PRIMARY_SECRET));
        assertFalse(configured.toString().contains(PREVIOUS_SECRET));
        assertFalse(realToken.toString().contains(v1Hex));
        assertFalse(String.valueOf(realToken.getPrincipal()).contains(v1Hex));
        assertFalse(String.valueOf(realToken.getCredentials()).contains(v1Hex));
        assertFalse(realToken.toString().contains("inv_shiro_100"));

        // 5. InMemoryPaymosEventReplayStore bounded LRU eviction & TTL expiry
        AtomicLong fakeClock = new AtomicLong(1_700_000_000L);
        InMemoryPaymosEventReplayStore bounded = new InMemoryPaymosEventReplayStore(2, 60L, fakeClock::get);
        assertTrue(bounded.tryAcquire("live:e1", 60L).isPresent());
        assertTrue(bounded.tryAcquire("live:e2", 60L).isPresent());
        assertTrue(bounded.tryAcquire("live:e3", 60L).isPresent());
        assertEquals(2, bounded.size());
        assertFalse(bounded.contains("live:e1"));
        assertTrue(bounded.contains("live:e2"));
        assertTrue(bounded.contains("live:e3"));
        fakeClock.addAndGet(61L);
        assertEquals(0, bounded.size());
        assertTrue(bounded.tryAcquire("live:e2", 60L).isPresent());
        // 6. Real Shiro PathMatchingFilter processPathConfig("/webhooks/paymos", null) path matching
        PaymosWebhookAuthenticatingFilter iniMountedFilter = new PaymosWebhookAuthenticatingFilter();
        iniMountedFilter.processPathConfig("/webhooks/paymos", null);
        MockResponse iniBadResp = new MockResponse();
        iniMountedFilter.doFilter(
                new MockRequest("POST", body)
                        .addHeader("Content-Type", "application/json")
                        .proxy(),
                iniBadResp.proxy(),
                (r, s) -> fail("Path-matched shiro.ini filter must reject missing signature")
        );
        assertEquals(401, iniBadResp.status);
        assertProblemResponseHeaders(iniBadResp, 401, "invalid_signature");
    }

    @Test
    void c1PreventsExistingJsessionIdSessionContaminationAndRestoresThreadContext() throws Exception {
        PaymosWebhookRealm paymosRealm = new PaymosWebhookRealm(() -> PRIMARY_SECRET, null);
        paymosRealm.setClockSeconds(() -> FIXED_NOW);
        DefaultWebSecurityManager webSm = new DefaultWebSecurityManager(paymosRealm);
        activeSecurityManager = webSm;
        SecurityUtils.setSecurityManager(webSm);

        MockHttpSession existingSession = new MockHttpSession("JSESSION-EXISTING-12345");
        byte[] body = invoicePaidJson("evt_session_iso_01", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String validSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, body, FIXED_NOW);

        // Pre-bind an existing session-attached WebSubject (simulating ShiroFilter with incoming JSESSIONID)
        MockRequest initialReq = new MockRequest("POST", body)
                .withSession(existingSession)
                .addHeader("Cookie", "JSESSIONID=" + existingSession.id)
                .addHeader("Content-Type", "application/json; charset=utf-8")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse resp = new MockResponse();
        WebSubject preExistingWebSubject = new WebSubject.Builder(webSm, initialReq.proxy(), resp.proxy()).buildWebSubject();
        assertNotNull(preExistingWebSubject.getSession(false), "Pre-existing session must be visible to original WebSubject");
        SubjectThreadState outerState = new SubjectThreadState(preExistingWebSubject);
        outerState.bind();
        // Reset counters after test-setup WebSubject creation so we strictly measure filter activity.
        existingSession.writes.set(0);
        existingSession.removes.set(0);

        try {
            // Test BOTH logoutAfterRequest=false and logoutAfterRequest=true: NEITHER touches existing HttpSession!
            for (boolean logoutFlag : new boolean[]{false, true}) {
                PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();
                filter.setLogoutAfterRequest(logoutFlag);

                MockRequest req = new MockRequest("POST", body)
                        .withSession(existingSession)
                        .addHeader("Cookie", "JSESSIONID=" + existingSession.id)
                        .addHeader("Content-Type", "application/json; charset=utf-8")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
                MockResponse r = new MockResponse();
                AtomicBoolean sawWebhookSubject = new AtomicBoolean(false);
                filter.doFilter(req.proxy(), r.proxy(), (sr, sp) -> {
                    Subject inside = SecurityUtils.getSubject();
                    assertTrue(inside.isAuthenticated());
                    assertTrue(inside.hasRole("paymos:webhook"));
                    assertTrue(inside.isPermitted("paymos:event:invoice:paid"));
                    assertNull(inside.getSession(false), "Ephemeral webhook Subject must have no session");
                    sawWebhookSubject.set(true);
                    ((HttpServletResponse) sp).setStatus(200);
                });

                assertTrue(sawWebhookSubject.get());
                assertEquals(200, r.status);
                assertEquals(0, existingSession.writes.get(), "HttpSession MUST NEVER be written during webhook login");
                assertEquals(0, existingSession.removes.get(), "HttpSession MUST NEVER have attributes removed");
                assertFalse(existingSession.invalidated.get(), "HttpSession MUST NEVER be invalidated");
                assertFalse(existingSession.attrs.containsKey(DefaultSubjectContext.PRINCIPALS_SESSION_KEY));
                assertFalse(existingSession.attrs.containsKey(DefaultSubjectContext.AUTHENTICATED_SESSION_KEY));
                assertFalse(existingSession.attrs.toString().contains("PaymosWebhookPrincipal"));
                assertEquals(preExistingWebSubject, ThreadContext.getSubject(),
                        "Outer ThreadContext Subject must be restored after webhook filter completes");
            }
        } finally {
            outerState.restore();
        }

        // Subsequent GET request carrying ONLY that JSESSIONID must NOT be authenticated as PaymosWebhookPrincipal!
        MockRequest followupGet = new MockRequest("GET", new byte[0])
                .withSession(existingSession)
                .addHeader("Cookie", "JSESSIONID=" + existingSession.id);
        WebSubject followupSubject = new WebSubject.Builder(webSm, followupGet.proxy(), new MockResponse().proxy())
                .buildWebSubject();
        assertFalse(followupSubject.isAuthenticated());
        assertFalse(followupSubject.hasRole("paymos:webhook"));
        assertNull(followupSubject.getPrincipals());

        // Standalone mount (no outer ShiroFilter, ThreadContext.getSubject() == null): must leave ThreadContext clean!
        assertNull(ThreadContext.getSubject());
        PaymosWebhookAuthenticatingFilter standalone = new PaymosWebhookAuthenticatingFilter();
        MockRequest standaloneReq = new MockRequest("POST", body)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig);
        MockResponse standaloneResp = new MockResponse();
        standalone.doFilter(standaloneReq.proxy(), standaloneResp.proxy(), (sr, sp) -> {
            assertTrue(SecurityUtils.getSubject().isAuthenticated());
            ((HttpServletResponse) sp).setStatus(200);
        });
        assertEquals(200, standaloneResp.status);
        assertNull(ThreadContext.getSubject(), "Standalone filter must leave ThreadContext.getSubject() null after doFilter");
    }

    @Test
    void h1Preserves409And400And503UnderMultiRealmModularRealmAuthenticator() throws Exception {
        AuthorizingRealm userRealm = new AuthorizingRealm() {
            @Override
            public boolean supports(AuthenticationToken token) {
                return token instanceof UsernamePasswordToken;
            }

            @Override
            protected AuthorizationInfo doGetAuthorizationInfo(PrincipalCollection principals) {
                return new SimpleAuthorizationInfo();
            }

            @Override
            protected AuthenticationInfo doGetAuthenticationInfo(AuthenticationToken token) {
                return null;
            }
        };

        AtomicBoolean breakReplayStore = new AtomicBoolean(false);
        InMemoryPaymosEventReplayStore delegateStore = new InMemoryPaymosEventReplayStore(100, 3600L, () -> FIXED_NOW);
        PaymosEventReplayStore toggleStore = new PaymosEventReplayStore() {
            @Override
            public Optional<String> tryAcquire(String key, long ttlSeconds) {
                if (breakReplayStore.get()) {
                    throw new IllegalStateException("redis unreachable");
                }
                return delegateStore.tryAcquire(key, ttlSeconds);
            }

            @Override
            public void release(String key, String ownerToken) {
                delegateStore.release(key, ownerToken);
            }
        };

        PaymosWebhookRealm paymosRealm = new PaymosWebhookRealm(() -> PRIMARY_SECRET, null);
        paymosRealm.setClockSeconds(() -> FIXED_NOW);
        paymosRealm.setReplayStore(toggleStore);
        activeSecurityManager = new DefaultSecurityManager(List.of(userRealm, paymosRealm));
        SecurityUtils.setSecurityManager(activeSecurityManager);

        PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();

        // 1. First delivery 200 -> duplicate 409 Conflict preserved through ModularRealmAuthenticator
        byte[] okBody = invoicePaidJson("evt_multi_realm_409", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String okSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, okBody, FIXED_NOW);
        MockResponse firstResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", okBody)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, okSig)
                        .proxy(),
                firstResp.proxy(),
                (r, s) -> ((HttpServletResponse) s).setStatus(200)
        );
        assertEquals(200, firstResp.status);

        MockResponse dupResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", okBody)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, okSig)
                        .proxy(),
                dupResp.proxy(),
                (r, s) -> fail("Duplicate must be rejected")
        );
        assertEquals(409, dupResp.status);
        assertProblemResponseHeaders(dupResp, 409, "duplicate_event");

        // 2. Domain violation -> 400 Bad Request preserved through ModularRealmAuthenticator
        String badJson = invoicePaidJson("evt_multi_realm_400", false, FIXED_NOW)
                .replace("\"status\":\"paid\"", "\"status\":\"PAID\"");
        byte[] badBody = badJson.getBytes(StandardCharsets.UTF_8);
        String badSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, badBody, FIXED_NOW);
        MockResponse badResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", badBody)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, badSig)
                        .proxy(),
                badResp.proxy(),
                (r, s) -> fail("Uppercase status must be rejected")
        );
        assertEquals(400, badResp.status);
        assertProblemResponseHeaders(badResp, 400, "invalid_invoice_status");

        // 3. Replay store unavailable -> 503 Service Unavailable preserved through ModularRealmAuthenticator
        breakReplayStore.set(true);
        byte[] storeFailBody = invoicePaidJson("evt_multi_realm_503", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String storeFailSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, storeFailBody, FIXED_NOW);
        MockResponse storeFailResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", storeFailBody)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, storeFailSig)
                        .proxy(),
                storeFailResp.proxy(),
                (r, s) -> fail("Broken replay store must fail closed with 503")
        );
        assertEquals(503, storeFailResp.status);
        assertProblemResponseHeaders(storeFailResp, 503, "replay_store_unavailable");
    }

    @Test
    void enforcesH3M1M2M3M4L2L4HardeningRegressions() throws Exception {
        InMemoryPaymosEventReplayStore replayStore = new InMemoryPaymosEventReplayStore(100, 3600L, () -> FIXED_NOW);
        createAndBindRealm(replayStore);
        PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();

        // H-3: Non-invoice event with payment_url / hosted_checkout_url rejected (400 invalid_checkout_url)
        String badWdUrl = "{"
                + "\"event_id\":\"evt_wd_url\","
                + "\"event_type\":\"withdrawal.completed\","
                + "\"version\":1,"
                + "\"occurred_at\":" + FIXED_NOW + ","
                + "\"data\":{"
                + "\"withdrawal_id\":\"wd_99\","
                + "\"status\":\"completed\","
                + "\"is_test\":false,"
                + "\"currency\":\"USDT\","
                + "\"amount\":\"10.00\","
                + "\"network\":\"TON\","
                + "\"chain_id\":-239,"
                + "\"payment_url\":\"https://evil.test/phish\""
                + "}"
                + "}";
        byte[] badWdUrlBytes = badWdUrl.getBytes(StandardCharsets.UTF_8);
        MockResponse badWdUrlResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", badWdUrlBytes)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER,
                                PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, badWdUrlBytes, FIXED_NOW))
                        .proxy(),
                badWdUrlResp.proxy(),
                (r, s) -> fail("Non-invoice payment_url must be rejected")
        );
        assertEquals(400, badWdUrlResp.status);
        assertProblemResponseHeaders(badWdUrlResp, 400, "invalid_checkout_url");

        // H-3: PaymosWebhookPrincipal constructor rejects unvalidated hostedCheckoutUrl directly
        assertThrows(IllegalArgumentException.class, () -> new PaymosWebhookPrincipal(
                "evt_x", "invoice.paid", 1, false, FIXED_NOW, FIXED_NOW, "inv_1", "inv_1",
                null, null, null, null, "paid", "USDT", "10.00", "TON", -239L,
                "https://evil.test/invoice/inv_1", null, null, "a".repeat(64), 0, 0, false
        ));

        // L-4: order.products[].unit_amount must be a canonical string, never a JSON number
        String badProductUnitAmount = "{"
                + "\"event_id\":\"evt_prod_float\","
                + "\"event_type\":\"invoice.paid\","
                + "\"version\":1,"
                + "\"occurred_at\":" + FIXED_NOW + ","
                + "\"data\":{"
                + "\"invoice_id\":\"inv_p1\","
                + "\"status\":\"paid\","
                + "\"is_test\":false,"
                + "\"order\":{\"amount\":\"20.00\",\"currency\":\"USD\",\"products\":[{\"name\":\"Pro\",\"unit_amount\":20.0}]}"
                + "}"
                + "}";
        byte[] badProdBytes = badProductUnitAmount.getBytes(StandardCharsets.UTF_8);
        MockResponse badProdResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", badProdBytes)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER,
                                PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, badProdBytes, FIXED_NOW))
                        .proxy(),
                badProdResp.proxy(),
                (r, s) -> fail("Numeric order.products[].unit_amount must be rejected")
        );
        assertEquals(400, badProdResp.status);
        assertProblemResponseHeaders(badProdResp, 400, "invalid_financial_field");

        // M-1: Downstream UnauthenticatedException returns clean 401 RFC 9457 without re-entering onAccessDenied
        byte[] unauthBody = invoicePaidJson("evt_m1_unauth", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String unauthSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, unauthBody, FIXED_NOW);
        MockRequest unauthReq = new MockRequest("POST", unauthBody)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, unauthSig);
        MockResponse unauthResp = new MockResponse();
        filter.doFilter(unauthReq.proxy(), unauthResp.proxy(), (r, s) -> {
            throw new UnauthenticatedException("downstream role/auth check failed");
        });
        assertEquals(401, unauthResp.status);
        assertEquals(1, unauthReq.streamOpens.get(), "Must NEVER re-open drained InputStream on UnauthenticatedException");
        assertProblemResponseHeaders(unauthResp, 401, "invalid_signature");

        // M-1 (wrapped in ServletException): also returns clean 401 RFC 9457 without re-opening InputStream
        byte[] wrappedUnauthBody = invoicePaidJson("evt_m1_wrapped_unauth", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String wrappedUnauthSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, wrappedUnauthBody, FIXED_NOW);
        MockRequest wrappedUnauthReq = new MockRequest("POST", wrappedUnauthBody)
                .addHeader("Content-Type", "application/json")
                .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, wrappedUnauthSig);
        MockResponse wrappedUnauthResp = new MockResponse();
        filter.doFilter(wrappedUnauthReq.proxy(), wrappedUnauthResp.proxy(), (r, s) -> {
            throw new ServletException("wrapped", new UnauthenticatedException("wrapped authz failure"));
        });
        assertEquals(401, wrappedUnauthResp.status);
        assertEquals(1, wrappedUnauthReq.streamOpens.get());
        assertProblemResponseHeaders(wrappedUnauthResp, 401, "invalid_signature");

        // M-2: Strict Transfer-Encoding, X-HTTP-Method, empty headers -> 415, charset=iso-8859-1 -> 415
        byte[] m2Body = invoicePaidJson("evt_m2_headers", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String m2Sig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, m2Body, FIXED_NOW);
        for (String badTe : List.of("chunked, chunked", "chunked, identity", "identity", "")) {
            MockResponse teResp = new MockResponse();
            filter.doFilter(
                    new MockRequest("POST", m2Body)
                            .addHeader("Content-Type", "application/json")
                            .addHeader("Transfer-Encoding", badTe)
                            .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, m2Sig)
                            .proxy(),
                    teResp.proxy(),
                    (r, s) -> fail("Bad Transfer-Encoding must be rejected: " + badTe)
            );
            assertEquals(400, teResp.status, "Expected 400 for Transfer-Encoding: " + badTe);
        }
        MockResponse dupTeResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", m2Body)
                        .addHeader("Content-Type", "application/json")
                        .addHeader("Transfer-Encoding", "chunked")
                        .addHeader("Transfer-Encoding", "chunked")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, m2Sig)
                        .proxy(),
                dupTeResp.proxy(),
                (r, s) -> fail("Duplicate Transfer-Encoding must be rejected")
        );
        assertEquals(400, dupTeResp.status);

        MockResponse xHttpMethodResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", m2Body)
                        .addHeader("X-HTTP-Method", "DELETE")
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, m2Sig)
                        .proxy(),
                xHttpMethodResp.proxy(),
                (r, s) -> fail("X-HTTP-Method override must be rejected")
        );
        assertEquals(405, xHttpMethodResp.status);

        MockResponse emptyHdrResp = new MockResponse();
        filter.doFilter(new MockRequest("POST", m2Body).proxy(), emptyHdrResp.proxy(), (r, s) -> fail());
        assertEquals(415, emptyHdrResp.status);
        assertTrue(emptyHdrResp.setContentTypeCalled.get(), "L-2: setContentType must be called explicitly");

        MockResponse latin1Resp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", m2Body)
                        .addHeader("Content-Type", "application/json; charset=iso-8859-1")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, m2Sig)
                        .proxy(),
                latin1Resp.proxy(),
                (r, s) -> fail("Non-UTF-8 charset must be rejected")
        );
        assertEquals(415, latin1Resp.status);

        // L-2: Null header name in getHeaderNames() enumeration does not throw NullPointerException
        MockResponse nullNameResp = new MockResponse();
        filter.doFilter(
                new MockRequest("POST", m2Body)
                        .includeNullHeaderName()
                        .addHeader("Content-Type", "application/json; charset=\"UTF-8\"")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, m2Sig)
                        .proxy(),
                nullNameResp.proxy(),
                (r, s) -> ((HttpServletResponse) s).setStatus(200)
        );
        assertEquals(200, nullNameResp.status);

        // M-4: Post-commit exception after 200 OK MUST NOT roll back replay lease!
        byte[] postCommitBody = invoicePaidJson("evt_m4_post_commit", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String postCommitSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, postCommitBody, FIXED_NOW);
        MockResponse committedResp = new MockResponse();
        assertThrows(ServletException.class, () -> filter.doFilter(
                new MockRequest("POST", postCommitBody)
                        .addHeader("Content-Type", "application/json")
                        .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, postCommitSig)
                        .proxy(),
                committedResp.proxy(),
                (r, s) -> {
                    HttpServletResponse hr = (HttpServletResponse) s;
                    hr.setStatus(200);
                    hr.getOutputStream().write("{\"ok\":true}".getBytes(StandardCharsets.UTF_8));
                    hr.getOutputStream().flush();
                    throw new ServletException("post-commit logging failure");
                }
        ));
        assertTrue(replayStore.contains("live:evt_m4_post_commit"),
                "Replay lease MUST remain committed after 200 OK response is committed");

        // M-3: O(1) amortized InMemoryPaymosEventReplayStore benchmark (10k acquisitions)
        AtomicLong benchClock = new AtomicLong(1_700_000_000L);
        InMemoryPaymosEventReplayStore perfStore = new InMemoryPaymosEventReplayStore(10_000, 300L, benchClock::get);
        long t0 = System.nanoTime();
        for (int i = 0; i < 10_000; i++) {
            assertTrue(perfStore.tryAcquire("live:perf_" + i, 300L).isPresent());
        }
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        assertTrue(elapsedMs < 250L, "10k replay-store acquisitions took " + elapsedMs + "ms (budget 250ms)");
    }

    @Test
    void r2C1AndR2M1IsolateNativeWebSessionManagerUriQueryParamsAndSuppressSetCookieHeaders() throws Exception {
        PaymosWebhookRealm paymosRealm = new PaymosWebhookRealm(() -> PRIMARY_SECRET, null);
        paymosRealm.setClockSeconds(() -> FIXED_NOW);
        DefaultWebSecurityManager webSm = new DefaultWebSecurityManager(paymosRealm);
        DefaultWebSessionManager nativeSessionManager = new DefaultWebSessionManager();
        nativeSessionManager.setSessionIdUrlRewritingEnabled(true);
        webSm.setSessionManager(nativeSessionManager);
        activeSecurityManager = webSm;
        SecurityUtils.setSecurityManager(webSm);

        // Create a real Shiro native session owned by an application user
        Subject appUserSubject = new Subject.Builder(webSm).buildSubject();
        Session nativeSession = appUserSubject.getSession(true);
        nativeSession.setAttribute("user", "alice");
        String sid = String.valueOf(nativeSession.getId());
        assertNotNull(sid);

        byte[] validBody = invoicePaidJson("evt_native_sm_01", false, FIXED_NOW).getBytes(StandardCharsets.UTF_8);
        String validSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, validBody, FIXED_NOW);

        // Verify baseline: without SessionlessHttpServletRequest, DefaultWebSessionManager DOES resolve ;JSESSIONID= and ?JSESSIONID=
        for (MockRequest probeReq : List.of(
                new MockRequest("POST", validBody).withRequestUri("/webhooks/paymos;JSESSIONID=" + sid),
                new MockRequest("POST", validBody).withQueryParam("JSESSIONID", sid),
                new MockRequest("POST", validBody).withQueryParam("jsessionid", sid)
        )) {
            WebSubject probeSubject = new WebSubject.Builder(webSm, probeReq.proxy(), new MockResponse().proxy())
                    .buildWebSubject();
            Session resolved = probeSubject.getSession(false);
            assertNotNull(resolved, "Baseline probe must resolve native session from URI/query param");
            assertEquals(sid, String.valueOf(resolved.getId()));
        }

        // R2-C1: Send signed webhooks carrying ;JSESSIONID=, ?JSESSIONID=, and ?jsessionid= for BOTH logoutAfterRequest=false and true
        for (boolean logoutFlag : new boolean[]{false, true}) {
            PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();
            filter.setLogoutAfterRequest(logoutFlag);

            List<MockRequest> transportCases = List.of(
                    new MockRequest("POST", validBody)
                            .withRequestUri("/webhooks/paymos;JSESSIONID=" + sid)
                            .addHeader("Content-Type", "application/json; charset=utf-8")
                            .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig),
                    new MockRequest("POST", validBody)
                            .withQueryParam("JSESSIONID", sid)
                            .addHeader("Content-Type", "application/json; charset=utf-8")
                            .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig),
                    new MockRequest("POST", validBody)
                            .withQueryParam("jsessionid", sid)
                            .addHeader("Content-Type", "application/json; charset=utf-8")
                            .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig)
            );

            for (MockRequest req : transportCases) {
                MockResponse resp = new MockResponse();
                AtomicBoolean downstreamRan = new AtomicBoolean(false);
                filter.doFilter(req.proxy(), resp.proxy(), (sr, sp) -> {
                    downstreamRan.set(true);
                    Subject sub = SecurityUtils.getSubject();
                    assertTrue(sub.isAuthenticated());
                    assertTrue(sub.hasRole("paymos:webhook"));
                    assertNull(sub.getSession(false), "Webhook subject must NEVER attach to native session");
                    HttpServletResponse liveResp = (HttpServletResponse) sp;
                    liveResp.addHeader("X-Downstream-Reachable", "yes");
                    liveResp.setStatus(200);
                });

                assertTrue(downstreamRan.get());
                assertEquals(200, resp.status);
                assertEquals("yes", resp.headers.get("x-downstream-reachable"));
                assertTrue(resp.setCookieHeaders.isEmpty(),
                        "R2-M1: No Set-Cookie header permitted on 200 response (logoutAfterRequest=" + logoutFlag
                                + "), saw: " + resp.setCookieHeaders);
                assertNull(req.attributes.get(ShiroHttpServletRequest.REFERENCED_SESSION_ID),
                        "Outer request must not receive Shiro REFERENCED_SESSION_ID attribute");
                assertNull(req.attributes.get(ShiroHttpServletRequest.REFERENCED_SESSION_ID_SOURCE),
                        "Outer request must not receive Shiro REFERENCED_SESSION_ID_SOURCE attribute");

                // Native session must remain intact, uncontaminated, and NOT destroyed even when logoutAfterRequest=true!
                Session after = webSm.getSession(new DefaultSessionKey(sid));
                assertNotNull(after, "Native session must survive webhook request (logoutAfterRequest=" + logoutFlag + ")");
                assertEquals("alice", after.getAttribute("user"));
                assertNull(after.getAttribute(DefaultSubjectContext.PRINCIPALS_SESSION_KEY),
                        "Native session must NEVER contain webhook principals");
                assertNull(after.getAttribute(DefaultSubjectContext.AUTHENTICATED_SESSION_KEY),
                        "Native session must NEVER be marked authenticated by webhook");
            }
        }

        // Subsequent subject bound to sid must NOT inherit PaymosWebhookPrincipal or webhook roles
        Subject followup = new Subject.Builder(webSm).sessionId(sid).buildSubject();
        assertFalse(followup.isAuthenticated());
        assertFalse(followup.hasRole("paymos:webhook"));
        assertNull(followup.getPrincipals());

        // R2-M1: Verify ZERO Set-Cookie headers (no rememberMe=deleteMe!) on 200, 400, and 401 for both logoutAfterRequest=false and true
        byte[] badDomainBody = invoicePaidJson("evt_m1_400", false, FIXED_NOW)
                .replace("\"status\":\"paid\"", "\"status\":\"PAID\"")
                .getBytes(StandardCharsets.UTF_8);
        String badDomainSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, badDomainBody, FIXED_NOW);
        String forgedSig = "t=" + FIXED_NOW + ",v1=" + "0".repeat(64);

        for (boolean logoutFlag : new boolean[]{false, true}) {
            PaymosWebhookAuthenticatingFilter filter = new PaymosWebhookAuthenticatingFilter();
            filter.setLogoutAfterRequest(logoutFlag);

            // 200 OK with incoming rememberMe cookie
            MockResponse r200 = new MockResponse();
            filter.doFilter(
                    new MockRequest("POST", validBody)
                            .addCookie(new Cookie("rememberMe", "c29tZWNvb2tpZQ=="))
                            .addHeader("Cookie", "rememberMe=c29tZWNvb2tpZQ==; JSESSIONID=" + sid)
                            .addHeader("Content-Type", "application/json")
                            .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, validSig)
                            .proxy(),
                    r200.proxy(),
                    (sr, sp) -> ((HttpServletResponse) sp).setStatus(200)
            );
            assertEquals(200, r200.status);
            assertTrue(r200.setCookieHeaders.isEmpty(),
                    "200 response leaked Set-Cookie (logoutAfterRequest=" + logoutFlag + "): " + r200.setCookieHeaders);

            // 400 Bad Request with incoming rememberMe cookie
            MockResponse r400 = new MockResponse();
            filter.doFilter(
                    new MockRequest("POST", badDomainBody)
                            .addCookie(new Cookie("rememberMe", "c29tZWNvb2tpZQ=="))
                            .addHeader("Cookie", "rememberMe=c29tZWNvb2tpZQ==; JSESSIONID=" + sid)
                            .addHeader("Content-Type", "application/json")
                            .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, badDomainSig)
                            .proxy(),
                    r400.proxy(),
                    (sr, sp) -> fail("400 payload must be rejected")
            );
            assertEquals(400, r400.status);
            assertTrue(r400.setCookieHeaders.isEmpty(),
                    "400 response leaked Set-Cookie (logoutAfterRequest=" + logoutFlag + "): " + r400.setCookieHeaders);

            // 401 Unauthorized with incoming rememberMe cookie
            MockResponse r401 = new MockResponse();
            filter.doFilter(
                    new MockRequest("POST", validBody)
                            .addCookie(new Cookie("rememberMe", "c29tZWNvb2tpZQ=="))
                            .addHeader("Cookie", "rememberMe=c29tZWNvb2tpZQ==; JSESSIONID=" + sid)
                            .addHeader("Content-Type", "application/json")
                            .addHeader(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, forgedSig)
                            .proxy(),
                    r401.proxy(),
                    (sr, sp) -> fail("401 payload must be rejected")
            );
            assertEquals(401, r401.status);
            assertTrue(r401.setCookieHeaders.isEmpty(),
                    "401 response leaked Set-Cookie (logoutAfterRequest=" + logoutFlag + "): " + r401.setCookieHeaders);
        }
    }

    private static void assertProblemResponseHeaders(MockResponse resp, int expectedStatus, String expectedCode) {
        assertEquals("application/problem+json; charset=utf-8", resp.headers.get("content-type"));
        assertEquals("nosniff", resp.headers.get("x-content-type-options"));
        assertEquals("no-store", resp.headers.get("cache-control"));
        String json = resp.bodyUtf8();
        Map<String, Object> parsed = PaymosJson.parseObject(json);
        assertEquals(Long.valueOf(expectedStatus), PaymosJson.getLong(parsed, "status"));
        assertEquals(expectedCode, PaymosJson.getString(parsed, "code"));
        assertFalse(json.contains(PRIMARY_SECRET));
        assertFalse(json.contains(PREVIOUS_SECRET));
        assertNull(parsed.get("stackTrace"));
    }

    private static final class MockRequest {
        private final String method;
        private final byte[] bodyBytes;
        private final ServletInputStream customStream;
        private final Map<String, List<String>> headers = new LinkedHashMap<>();
        private final Map<String, Object> attributes = new LinkedHashMap<>();
        private final Map<String, String[]> queryParams = new LinkedHashMap<>();
        private final List<Cookie> cookies = new ArrayList<>();
        private final AtomicBoolean sessionRequested = new AtomicBoolean(false);
        private final AtomicInteger streamOpens = new AtomicInteger(0);
        private String requestUri = "/webhooks/paymos";
        private String queryString;
        private MockHttpSession attachedSession;
        private boolean includeNullHeader;
        private boolean failOnStream;

        MockRequest(String method, byte[] bodyBytes) {
            this.method = method;
            this.bodyBytes = bodyBytes;
            this.customStream = null;
        }

        MockRequest(String method, ServletInputStream customStream) {
            this.method = method;
            this.bodyBytes = null;
            this.customStream = customStream;
        }

        MockRequest addHeader(String name, String value) {
            headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            return this;
        }

        MockRequest withRequestUri(String uri) {
            this.requestUri = uri;
            return this;
        }

        MockRequest withQueryParam(String name, String value) {
            queryParams.put(name, new String[]{value});
            this.queryString = (this.queryString == null || this.queryString.isEmpty())
                    ? name + "=" + value
                    : this.queryString + "&" + name + "=" + value;
            return this;
        }

        MockRequest addCookie(Cookie cookie) {
            cookies.add(cookie);
            return this;
        }

        MockRequest withSession(MockHttpSession session) {
            this.attachedSession = session;
            return this;
        }

        MockRequest includeNullHeaderName() {
            this.includeNullHeader = true;
            return this;
        }

        MockRequest failOnGetInputStream() {
            this.failOnStream = true;
            return this;
        }

        HttpServletRequest proxy() {
            AtomicBoolean streamConsumed = new AtomicBoolean(false);
            return (HttpServletRequest) Proxy.newProxyInstance(
                    HttpServletRequest.class.getClassLoader(),
                    new Class<?>[]{HttpServletRequest.class},
                    (proxy, m, args) -> switch (m.getName()) {
                        case "getMethod" -> method;
                        case "getRemoteHost", "getRemoteAddr" -> "203.0.113.42";
                        case "getRequestURI" -> requestUri;
                        case "getRequestURL" -> new StringBuffer("http://localhost" + requestUri);
                        case "getQueryString" -> queryString;
                        case "getParameter" -> {
                            String[] vals = queryParams.get((String) args[0]);
                            yield (vals != null && vals.length > 0) ? vals[0] : null;
                        }
                        case "getParameterValues" -> queryParams.get((String) args[0]);
                        case "getParameterMap" -> Collections.unmodifiableMap(queryParams);
                        case "getParameterNames" -> Collections.enumeration(queryParams.keySet());
                        case "getContextPath" -> "";
                        case "getServletPath" -> "/webhooks/paymos";
                        case "getPathInfo" -> null;
                        case "getRequestedSessionId" -> attachedSession != null ? attachedSession.id : null;
                        case "isRequestedSessionIdValid", "isRequestedSessionIdFromCookie" -> attachedSession != null;
                        case "getCookies" -> {
                            List<Cookie> all = new ArrayList<>(cookies);
                            if (attachedSession != null) {
                                all.add(new Cookie("JSESSIONID", attachedSession.id));
                            }
                            yield all.isEmpty() ? null : all.toArray(new Cookie[0]);
                        }
                        case "getContentLength" -> {
                            long cl = contentLengthLong();
                            yield cl > Integer.MAX_VALUE ? -1 : (int) cl;
                        }
                        case "getContentLengthLong" -> contentLengthLong();
                        case "getHeaderNames" -> {
                            List<String> names = new ArrayList<>();
                            if (includeNullHeader) {
                                names.add(null);
                            }
                            names.addAll(headers.keySet());
                            yield Collections.enumeration(names);
                        }
                        case "getHeaders" -> {
                            String target = (String) args[0];
                            List<String> matched = new ArrayList<>();
                            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                                if (e.getKey().equalsIgnoreCase(target)) {
                                    matched.addAll(e.getValue());
                                }
                            }
                            yield Collections.enumeration(matched);
                        }
                        case "getHeader" -> {
                            String target = (String) args[0];
                            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                                if (e.getKey().equalsIgnoreCase(target) && !e.getValue().isEmpty()) {
                                    yield e.getValue().get(0);
                                }
                            }
                            yield null;
                        }
                        case "getInputStream" -> {
                            streamOpens.incrementAndGet();
                            if (failOnStream) {
                                fail("getInputStream() must not be invoked when Content-Length exceeds maxBodyBytes");
                            }
                            if (customStream != null) {
                                yield customStream;
                            }
                            if (!streamConsumed.compareAndSet(false, true)) {
                                yield new ByteArrayServletInputStream(new byte[0]);
                            }
                            yield new ByteArrayServletInputStream(bodyBytes);
                        }
                        case "getAttribute" -> attributes.get(args[0]);
                        case "setAttribute" -> {
                            attributes.put((String) args[0], args[1]);
                            yield null;
                        }
                        case "removeAttribute" -> {
                            attributes.remove(args[0]);
                            yield null;
                        }
                        case "getSession" -> {
                            boolean create = args == null || args.length == 0 || Boolean.TRUE.equals(args[0]);
                            if (attachedSession != null && !attachedSession.invalidated.get()) {
                                yield attachedSession.proxy();
                            }
                            if (create) {
                                sessionRequested.set(true);
                            }
                            yield null;
                        }
                        case "toString" -> "MockHttpServletRequest[" + method + "]";
                        case "hashCode" -> System.identityHashCode(proxy);
                        case "equals" -> proxy == args[0];
                        default -> defaultReturn(m.getReturnType());
                    }
            );
        }

        private long contentLengthLong() {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if ("content-length".equalsIgnoreCase(e.getKey()) && e.getValue().size() == 1) {
                    try {
                        return Long.parseLong(e.getValue().get(0).trim());
                    } catch (NumberFormatException ignored) {
                        return -1L;
                    }
                }
            }
            return -1L;
        }
    }

    private static final class MockHttpSession {
        private final String id;
        private final Map<String, Object> attrs = new LinkedHashMap<>();
        private final AtomicInteger writes = new AtomicInteger(0);
        private final AtomicInteger removes = new AtomicInteger(0);
        private final AtomicBoolean invalidated = new AtomicBoolean(false);
        private final long createdAt = System.currentTimeMillis();

        MockHttpSession(String id) {
            this.id = id;
        }

        HttpSession proxy() {
            return (HttpSession) Proxy.newProxyInstance(
                    HttpSession.class.getClassLoader(),
                    new Class<?>[]{HttpSession.class},
                    (proxy, m, args) -> switch (m.getName()) {
                        case "getId" -> id;
                        case "getCreationTime", "getLastAccessedTime" -> createdAt;
                        case "getMaxInactiveInterval" -> 1800;
                        case "getAttribute" -> attrs.get(args[0]);
                        case "getAttributeNames" -> Collections.enumeration(attrs.keySet());
                        case "setAttribute" -> {
                            writes.incrementAndGet();
                            attrs.put((String) args[0], args[1]);
                            yield null;
                        }
                        case "removeAttribute" -> {
                            removes.incrementAndGet();
                            attrs.remove(args[0]);
                            yield null;
                        }
                        case "invalidate" -> {
                            invalidated.set(true);
                            attrs.clear();
                            yield null;
                        }
                        case "toString" -> "MockHttpSession[" + id + "]";
                        case "hashCode" -> System.identityHashCode(proxy);
                        case "equals" -> proxy == args[0];
                        default -> defaultReturn(m.getReturnType());
                    }
            );
        }
    }

    private static final class MockResponse {
        private int status = 200;
        private boolean committed;
        private final Map<String, String> headers = new LinkedHashMap<>();
        private final List<String> setCookieHeaders = new ArrayList<>();
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private final AtomicInteger contentLength = new AtomicInteger(-1);
        private final AtomicBoolean setContentTypeCalled = new AtomicBoolean(false);

        HttpServletResponse proxy() {
            return (HttpServletResponse) Proxy.newProxyInstance(
                    HttpServletResponse.class.getClassLoader(),
                    new Class<?>[]{HttpServletResponse.class},
                    (proxy, m, args) -> switch (m.getName()) {
                        case "setStatus" -> {
                            status = (Integer) args[0];
                            yield null;
                        }
                        case "getStatus" -> status;
                        case "addCookie" -> {
                            Cookie c = (Cookie) args[0];
                            setCookieHeaders.add(c.getName() + "=" + c.getValue());
                            yield null;
                        }
                        case "setHeader", "addHeader" -> {
                            String name = (String) args[0];
                            String val = (String) args[1];
                            if ("set-cookie".equalsIgnoreCase(name)) {
                                setCookieHeaders.add(val);
                            }
                            headers.put(name.toLowerCase(Locale.ROOT), val);
                            yield null;
                        }
                        case "encodeURL", "encodeRedirectURL" -> args[0];
                        case "getHeader" -> headers.get(((String) args[0]).toLowerCase(Locale.ROOT));
                        case "setContentType" -> {
                            setContentTypeCalled.set(true);
                            headers.put("content-type", (String) args[0]);
                            yield null;
                        }
                        case "setContentLength" -> {
                            contentLength.set((Integer) args[0]);
                            yield null;
                        }
                        case "isCommitted" -> committed;
                        case "getOutputStream" -> new ServletOutputStream() {
                            @Override
                            public boolean isReady() {
                                return true;
                            }

                            @Override
                            public void setWriteListener(WriteListener writeListener) {
                                throw new UnsupportedOperationException();
                            }

                            @Override
                            public void write(int b) {
                                out.write(b);
                            }

                            @Override
                            public void write(byte[] b, int off, int len) {
                                out.write(b, off, len);
                            }

                            @Override
                            public void flush() {
                                committed = true;
                            }
                        };
                        case "toString" -> "MockHttpServletResponse[" + status + "]";
                        case "hashCode" -> System.identityHashCode(proxy);
                        case "equals" -> proxy == args[0];
                        default -> defaultReturn(m.getReturnType());
                    }
            );
        }

        String bodyUtf8() {
            return out.toString(StandardCharsets.UTF_8);
        }
    }

    private static final class ByteArrayServletInputStream extends ServletInputStream {
        private final ByteArrayInputStream delegate;

        ByteArrayServletInputStream(byte[] bytes) {
            this.delegate = new ByteArrayInputStream(bytes);
        }

        @Override
        public int read() {
            return delegate.read();
        }

        @Override
        public int read(byte[] b, int off, int len) {
            return delegate.read(b, off, len);
        }

        @Override
        public boolean isFinished() {
            return delegate.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException();
        }
    }

    private static Object defaultReturn(Class<?> returnType) {
        if (!returnType.isPrimitive()) {
            return null;
        }
        if (returnType == boolean.class) {
            return Boolean.FALSE;
        }
        if (returnType == int.class) {
            return 0;
        }
        if (returnType == long.class) {
            return 0L;
        }
        return 0;
    }
}
