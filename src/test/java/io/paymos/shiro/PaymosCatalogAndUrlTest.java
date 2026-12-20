package io.paymos.shiro;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpRequest;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Verifies Paymos canonical catalogs, signed {@code chain_id} mappings, monotonic invoice status
 * transitions, Hosted Checkout URL allowlist &amp; invoice binding, loopback API origin opt-in,
 * credential role/environment guards, {@link PaymosMerchantSigner} masking, and strict RFC 8259
 * JSON depth limits.
 */
final class PaymosCatalogAndUrlTest {

    @Test
    void enforcesExactAssetsNetworksChainIdsFiatsStatusesAndEvents() {
        // 4 stablecoins (2dp) strictly separate from gold-backed XAUT (6dp)
        assertEquals(List.of("USDT", "USDC", "USD1", "DAI"), PaymosCatalog.STABLECOINS);
        assertEquals(List.of("XAUT"), PaymosCatalog.GOLD_BACKED_ASSETS);
        assertEquals(5, PaymosCatalog.SUPPORTED_ASSETS.size());
        for (String sc : PaymosCatalog.STABLECOINS) {
            assertTrue(PaymosCatalog.isStablecoin(sc));
            assertFalse(PaymosCatalog.isGoldBackedAsset(sc));
            assertEquals("stablecoin", PaymosCatalog.assetClassOf(sc));
            assertEquals(2, PaymosCatalog.getCurrencyDecimals(sc));
        }
        assertFalse(PaymosCatalog.isStablecoin("XAUT"));
        assertTrue(PaymosCatalog.isGoldBackedAsset("XAUT"));
        assertEquals("gold_backed", PaymosCatalog.assetClassOf("XAUT"));
        assertEquals(6, PaymosCatalog.getCurrencyDecimals("XAUT"));

        // Exact 45 ISO 4217 fiats (4 x 0dp, 2 x 3dp, 39 x 2dp)
        assertEquals(45, PaymosCatalog.FIAT_CURRENCIES.size());
        long zeroDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 0).count();
        long twoDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 2).count();
        long threeDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 3).count();
        assertEquals(4, zeroDp);
        assertEquals(39, twoDp);
        assertEquals(2, threeDp);
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("JPY"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("KRW"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("VND"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("CLP"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("BHD"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("KWD"));
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("USD"));

        // Amount decimal validation
        assertEquals("1000", PaymosCatalog.validateInvoiceAmount("1000", "JPY"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("10.5", "JPY"));
        assertEquals("1.250", PaymosCatalog.validateInvoiceAmount("1.250", "KWD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("1.2505", "KWD"));
        assertEquals("0.015500", PaymosCatalog.validateInvoiceAmount("0.015500", "XAUT"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("0.0155001", "XAUT"));

        // Exact 13 deposit networks vs 11 withdrawal / Payment Channel networks (NEAR & SUI deposit-only)
        assertEquals(13, PaymosCatalog.INVOICE_DEPOSIT_NETWORKS.size());
        assertEquals(11, PaymosCatalog.WITHDRAWAL_NETWORKS.size());
        assertEquals(11, PaymosCatalog.PAYMENT_CHANNEL_NETWORKS.size());
        assertTrue(PaymosCatalog.isInvoiceDepositNetwork("NEAR"));
        assertTrue(PaymosCatalog.isInvoiceDepositNetwork("SUI"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("NEAR"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("SUI"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("NEAR"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("SUI"));
        assertFalse(PaymosCatalog.isPaymentChannelNetwork("NEAR"));
        assertFalse(PaymosCatalog.isPaymentChannelNetwork("SUI"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.normalizePaymentChannelNetwork("NEAR"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.normalizePaymentChannelNetwork("SUI"));

        // Signed negative non-EVM chain IDs + positive mainnet chain IDs
        assertTrue(PaymosCatalog.isKnownChainId(-239L));
        assertTrue(PaymosCatalog.isKnownChainId(-3L));
        assertTrue(PaymosCatalog.isKnownChainId(-2L));
        assertTrue(PaymosCatalog.isKnownChainId(-15L));
        assertTrue(PaymosCatalog.isKnownChainId(-21L));
        assertFalse(PaymosCatalog.isKnownChainId(0L));
        assertFalse(PaymosCatalog.isKnownChainId(-999L));
        assertEquals("TON", PaymosCatalog.networkForChainId(-239L));
        assertEquals("TON", PaymosCatalog.networkForChainId(-3L));
        assertEquals("SOL", PaymosCatalog.networkForChainId(-2L));
        assertEquals("NEAR", PaymosCatalog.networkForChainId(-15L));
        assertEquals("SUI", PaymosCatalog.networkForChainId(-21L));
        assertTrue(PaymosCatalog.isDepositOnlyChainId(-15L));
        assertTrue(PaymosCatalog.isDepositOnlyChainId(-21L));
        assertFalse(PaymosCatalog.isDepositOnlyChainId(-239L));
        assertFalse(PaymosCatalog.isDepositOnlyChainId(-2L));
        assertTrue(PaymosCatalog.chainIdMatchesNetwork(-239L, "TON"));
        assertTrue(PaymosCatalog.chainIdMatchesNetwork(-3L, "TON"));
        assertFalse(PaymosCatalog.chainIdMatchesNetwork(-239L, "ERC20"));

        // Exact 9 wire InvoiceStatus + strict lowercase parsing (L-4) + monotonic transitions
        assertEquals(9, PaymosCatalog.InvoiceStatus.values().length);
        assertEquals(PaymosCatalog.InvoiceStatus.EXPIRED, PaymosCatalog.InvoiceStatus.fromWireValue("expired"));
        assertNull(PaymosCatalog.InvoiceStatus.fromWireValue("EXPIRED"));
        assertNull(PaymosCatalog.InvoiceStatus.fromWireValue("Paid"));
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.AWAITING_CLIENT, PaymosCatalog.InvoiceStatus.AWAITING_PAYMENT));
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.AWAITING_PAYMENT, PaymosCatalog.InvoiceStatus.CONFIRMING));
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.CONFIRMING, PaymosCatalog.InvoiceStatus.PAID));
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.PAID, PaymosCatalog.InvoiceStatus.PAID));
        assertFalse(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.PAID, PaymosCatalog.InvoiceStatus.CONFIRMING));
        assertFalse(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.EXPIRED, PaymosCatalog.InvoiceStatus.PAID));
        assertFalse(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.CONFIRMING, PaymosCatalog.InvoiceStatus.AWAITING_PAYMENT));

        // Exact 18 webhook events + invoice.paid_late invariant
        assertEquals(18, PaymosCatalog.WEBHOOK_EVENTS.size());
        assertEquals(18, PaymosCatalog.WebhookEventType.values().length);
        assertTrue(PaymosCatalog.isValidPaidLateState("expired", 1_700_000_100L));
        assertTrue(PaymosCatalog.isValidPaidLateState("underpaid", 1_700_000_100L));
        assertFalse(PaymosCatalog.isValidPaidLateState("paid", 1_700_000_100L));
        assertFalse(PaymosCatalog.isValidPaidLateState("paid_over", 1_700_000_100L));
        assertFalse(PaymosCatalog.isValidPaidLateState("expired", null));
        assertFalse(PaymosCatalog.isValidPaidLateState("expired", 0L));
    }

    @Test
    void enforcesApiOriginLockAndLoopbackOptIn() {
        assertEquals("https://api.paymos.io", PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io"));
        assertEquals("https://api.paymos.io", PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io/"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://127.0.0.1:8080"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://localhost:8080"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://[::1]:8080"));

        assertEquals("http://127.0.0.1:9090", PaymosCheckoutUrl.validateApiBaseUrl("http://127.0.0.1:9090", true));
        assertEquals("http://localhost:9090", PaymosCheckoutUrl.validateApiBaseUrl("http://localhost:9090/", true));
        assertEquals("http://[::1]:9090", PaymosCheckoutUrl.validateApiBaseUrl("http://[::1]:9090", true));
        assertEquals("http://[::1]", PaymosCheckoutUrl.validateApiBaseUrl("http://[::1]", true));

        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("http://127.0.0.1.evil.test:8080", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("http://[::2]:8080", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("https://evil.test", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("http://user@127.0.0.1:8080", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("http://127.0.0.1:8080/v1", true));
    }

    @Test
    void enforcesHostedCheckoutAllowlistAndInvoiceBinding() {
        assertEquals(
                "https://checkout.paymos.io/invoice/inv_123",
                PaymosCheckoutUrl.validateBoundToInvoice("https://checkout.paymos.io/invoice/inv_123", "inv_123").toASCIIString()
        );
        assertEquals(
                "https://pay.paymos.io/i/inv_123",
                PaymosCheckoutUrl.validateBoundToInvoice("https://pay.paymos.io/i/inv_123", "inv_123").toASCIIString()
        );

        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateBoundToInvoice("https://checkout.paymos.io/invoice/inv_other", "inv_123"));

        for (String bad : List.of(
                "https://" + "paymos.io" + "/i/inv_123",
                "https://checkout.paymos.io:443/invoice/inv_123",
                "https://checkout.paymos.io./invoice/inv_123",
                "https://checkout.paymos.io/invoice/inv_123?next=https://evil.test",
                "https://checkout.paymos.io/invoice/inv_123#frag",
                "https://checkout.paymos.io/invoice/inv_%31",
                "http://checkout.paymos.io/invoice/inv_123",
                "javascript:alert(1)"
        )) {
            assertFalse(PaymosCheckoutUrl.isValid(bad), "Expected rejected URL: " + bad);
        }
    }

    @Test
    void enforcesCredentialRolesEnvironmentsRouteGuardsAndSignerMasking() {
        String livePayKey = String.join("_", "pk", "live", "demo1");
        String liveSec = String.join("_", "sk", "live", "sec1");
        String testPayKey = String.join("_", "pk", "test", "demo1");
        String testPayoutKey = String.join("_", "rk", "test", "demo1");
        String testSec = String.join("_", "sk", "test", "sec1");

        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair(testPayKey, String.join("_", "rs", "test", "sec1")));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair(String.join("_", "wgt", "pub1"), testSec));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair(livePayKey, testSec));

        PaymosRedactor.KeyMetadata livePayMeta = PaymosRedactor.validateCredentialPair(livePayKey, liveSec);
        PaymosRedactor.KeyMetadata testPayMeta = PaymosRedactor.validateCredentialPair(testPayKey, testSec);
        PaymosRedactor.KeyMetadata testPayoutMeta = PaymosRedactor.validateCredentialPair(testPayoutKey, testSec);

        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/time", testPayMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/balances", testPayMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/withdrawals", testPayMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/invoices", testPayoutMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/refunds", testPayoutMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/payment-channels", testPayoutMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/sandbox/invoices/inv_1/simulate-payment", livePayMeta));

        PaymosSigner.validateRouteForCredential("/v1/sandbox/invoices/inv_1/simulate-payment", testPayMeta);
        PaymosSigner.validateRouteForCredential("/v1/balances", testPayoutMeta);

        // H-2: Matrix parameters (';' / '%3B') and '..;foo' bypasses MUST be rejected across all 7 PoCs
        String livePayoutKey = String.join("_", "rk", "live", "demo1");
        PaymosRedactor.KeyMetadata livePayoutMeta = PaymosRedactor.validateCredentialPair(livePayoutKey, liveSec);
        for (String matrixPath : List.of(
                "/v1/withdrawals;x",
                "/v1/balances;x",
                "/v1/time;x",
                "/v1/sandbox;x/invoices/inv_1/simulate-payment",
                "/v1/withdrawals%3Bx",
                "/v1/..;foo/balances",
                "/v1/invoices;x"
        )) {
            assertThrows(IllegalArgumentException.class,
                    () -> PaymosCheckoutUrl.validateApiPath(matrixPath),
                    "Matrix path must be rejected: " + matrixPath);
            assertThrows(IllegalArgumentException.class,
                    () -> PaymosSigner.validateRouteForCredential(matrixPath, testPayMeta),
                    "Matrix route guard must reject payment key: " + matrixPath);
            assertThrows(IllegalArgumentException.class,
                    () -> PaymosSigner.validateRouteForCredential(matrixPath, livePayoutMeta),
                    "Matrix route guard must reject payout key: " + matrixPath);
        }

        // M-5: Reusing HttpRequest.Builder with applyToHttpRequestBuilder must overwrite via setHeader (no duplicates)
        PaymosMerchantSigner signer = PaymosMerchantSigner.create(testPayKey, testSec);
        HttpRequest.Builder sharedBuilder = HttpRequest.newBuilder().GET();
        signer.applyToHttpRequestBuilder(sharedBuilder, "GET", "/v1/invoices", null, null, 1_700_000_001L);
        signer.applyToHttpRequestBuilder(sharedBuilder, "GET", "/v1/invoices", null, null, 1_700_000_002L);
        HttpRequest builtReq = sharedBuilder.build();
        assertEquals(1, builtReq.headers().allValues("Authorization").size());
        assertEquals(1, builtReq.headers().allValues("X-Request-Timestamp").size());
        assertEquals("1700000002", builtReq.headers().firstValue("X-Request-Timestamp").orElse(null));
        assertEquals(1, builtReq.headers().allValues("User-Agent").size());
        assertEquals(1, builtReq.headers().allValues("Accept").size());

        String repr = signer.toString();
        assertTrue(repr.contains("pk_test_****"));
        assertFalse(repr.contains("demo1"));
        assertFalse(repr.contains("sec1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosMerchantSigner.create(testPayKey, () -> testSec, "http://127.0.0.1:8080", false, () -> 1_700_000_000L));
        PaymosMerchantSigner loopbackSigner = PaymosMerchantSigner.create(
                testPayKey, () -> testSec, "http://127.0.0.1:8080", true, () -> 1_700_000_000L);
        assertEquals("http://127.0.0.1:8080/v1/invoices",
                loopbackSigner.resolveRequestUri("/v1/invoices", null).toASCIIString());
    }

    @Test
    void enforcesStrictRfc8259JsonParserLimits() {
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":NaN}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":Infinity}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":-Infinity}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":\"\\uD800\"}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":1,\"a\":2}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":01}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{}\"trailing\""));

        String depth32 = "[".repeat(32) + "]".repeat(32);
        String depth33 = "[".repeat(33) + "]".repeat(33);
        assertNotNull(PaymosJson.parse(depth32));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse(depth33));
    }
}
