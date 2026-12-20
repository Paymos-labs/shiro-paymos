package io.paymos.shiro;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Exhaustive Wave 52/53 redactor torture suite, RFC 9110 section 11.2 BWS before &amp; after '='
 * verification, O(N) performance benchmarks (64 KB backslash run &amp; 1 MiB CSI flood + adversarial
 * floods), zero false-positive verification on {@code WWW-Authenticate}, and RFC 9457 Problem
 * Details security tests.
 */
final class PaymosRedactorAndProblemDetailsTest {

    private record HostileCase(String name, String input, String leak, String... explicit) {
    }

    @Test
    void redactsAllWave52And53HostileAnsiC1EscapeAndRfc9110BwsPocs() {
        String credTail = String.join("_", "test", "SECRET99");
        String realTail = String.join("_", "test", "REAL99");
        String liveTail = String.join("_", "live", "REALSECRET999");

        List<HostileCase> cases = List.of(
                new HostileCase("csi_s_k_K", "\u001b[s\u001b[k\u001b[K_" + credTail, "SECRET99"),
                new HostileCase("csi_S_K_m", "\u001b[S\u001b[K\u001b[m_" + credTail, "SECRET99"),
                new HostileCase("csi_s_k_H", "\u001b[s\u001b[k\u001b[H_" + credTail, "SECRET99"),
                new HostileCase("csi_s_k_B", "\u001b[s\u001b[k\u001b[B_" + credTail, "SECRET99"),
                new HostileCase("csi_s_k_G", "\u001b[s\u001b[k\u001b[G_" + credTail, "SECRET99"),
                new HostileCase("csi_s_k_J", "\u001b[s\u001b[k\u001b[J_" + credTail, "SECRET99"),
                new HostileCase("hmac_csi_A_B", "HMAC-SH\u001b[A\u001b[B256 mykey:SIG123456", "SIG123456"),
                new HostileCase("hmac_c1_A_B", "HMAC-SH\u009bA\u009bB256 mykey:SIG123456", "SIG123456"),
                new HostileCase("v1_all_hex_csi", "v1=012345678\u001b[0123456789a\u001b[Kbcdef", "bcdef"),
                new HostileCase("v1_c1_csi", "v1=01234567\u009b89abcdef", "89abcdef"),
                new HostileCase("csi_0_sk", "\u001b[0sk_" + realTail, "REAL99"),
                new HostileCase("csi_0_pk", "\u001b[0pk_live_REAL99", "REAL99"),
                new HostileCase("csi_0_bearer", "\u001b[0Bearer REALTOKEN99", "REALTOKEN99"),
                new HostileCase("csi_0_v1", "\u001b[0v1=0123456789abcdef", "0123456789abcdef"),
                new HostileCase("esc2_s_k_M", "\u001bs\u001bk\u001bM_" + credTail, "SECRET99"),
                new HostileCase("c1_csi_s_k_K", "\u009bs\u009bk\u009bK_" + credTail, "SECRET99"),
                new HostileCase("c1_csi_0_sk", "\u009b0sk_" + realTail, "REAL99"),
                new HostileCase("nf_esc_sk", "\u001b sk\u001b[31m_" + credTail, "SECRET99"),
                new HostileCase("dcs_escM_sk", "\u001bPsk\u001bM_" + credTail + "\u001b\\", "SECRET99"),
                new HostileCase("osc_apc_keep_us", "pk\u001b]0;hi\u0007\u001b_test_KEEPUS99\u001b\\", "KEEPUS99"),
                new HostileCase("osc_dcs_sel", "\u001b]0;noise\u0007\u001bPsk_test_SEL111\u001b\\", "SEL111"),
                new HostileCase("plain_json_v1",
                        "{\"v1\":\"8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b\"}",
                        "8f62822925c2d12a"),
                new HostileCase("v1_quoted_spaces", "v1= \"   0123456789abcdef\"", "0123456789abcdef"),
                new HostileCase("v1_double_eq", "v1==0123456789abcdef", "0123456789abcdef"),
                new HostileCase("v1_colon_eq", "v1:=0123456789abcdef", "0123456789abcdef"),
                new HostileCase("bearer_eq", "Bearer=REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_eq_eq", "Bearer==REALTOKEN99", "REALTOKEN99"),
                new HostileCase("basic_eq", "Basic=dXNlcjpwYXNz", "dXNlcjpwYXNz"),
                new HostileCase("token_eq", "Token=REALTOKEN99", "REALTOKEN99"),
                new HostileCase("hmac_eq3", "HMAC-SHA256===mykey:SIG123456", "SIG123456"),
                new HostileCase("bearer_colon_realm", "Bearer:realm=REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_u0022", "Bearer \"REAL\\u0022TOKEN99\"", "TOKEN99"),
                new HostileCase("bearer_x22", "Bearer \"REAL\\x22TOKEN99\"", "TOKEN99"),
                new HostileCase("bearer_empty_quotes", "Bearer \"\" REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_wrapped_scheme", "Bearer \"Bearer\" REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_paren_scheme", "Bearer (Bearer) REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_csi_glued", "Be\u001b[31marerBearer REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_csi_space_split", "Bearer ABCD1234\u001b[31m EFGH5678", "EFGH5678"),
                new HostileCase("aborted_csi_cred", "sk_test_head\u001b[12345678", "12345678"),
                new HostileCase("aborted_csi_bearer", "Bearer head1234\u001b[12345678", "12345678"),
                new HostileCase("unterminated_osc_cred", "sk_test_head\u001b]0;tail99", "tail99"),
                new HostileCase("unterminated_osc_v1", "v1=0123456789abcdef\u001b]0;fedcba9876543210", "fedcba9876543210"),
                new HostileCase("post_strip_ansi", "s\u001b[31m%1\u001b[31mb[31mk_" + liveTail, "REALSECRET999"),
                new HostileCase("explicit_csi", "\u001b[H\u001b[A\u001b[Bsecret1234", "secret1234", "HAsecret1234"),
                new HostileCase("explicit_c1_csi", "\u009bH\u009bA\u009bBsecret1234", "secret1234", "HAsecret1234"),
                new HostileCase("c2_auth_basic_realm_unq", "Authorization: Basic realm=SECRETTOKEN99", "SECRETTOKEN99"),
                new HostileCase("c2_auth_bearer_realm_unq",
                        String.join(": ", "Authorization", "Bearer realm=SECRETTOKEN99"), "SECRETTOKEN99"),
                new HostileCase("c2_auth_bearer_scope_unq",
                        String.join(": ", "Authorization", "Bearer scope=SECRETTOKEN99"), "SECRETTOKEN99"),
                new HostileCase("c2_auth_basic_realm_quoted", "Authorization: Basic realm=\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("c2_proxy_auth_bearer_scope_quoted",
                        String.join(": ", "Proxy-Authorization", "Bearer scope=\"SECRETTOKEN99\""), "SECRETTOKEN99"),
                // RFC 9110 section 11.2 BWS before & after '='
                new HostileCase("rfc9110_bws_basic_quoted_both", "Authorization: Basic realm = \"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("rfc9110_bws_basic_quoted_tab", "Authorization: Basic realm\t=\t\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("rfc9110_bws_basic_quoted_after", "Authorization: Basic realm= \"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("rfc9110_bws_basic_quoted_before", "Authorization: Basic realm =\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("rfc9110_bws_basic_unquoted_both", "Authorization: Basic realm = SECRETTOKEN99", "SECRETTOKEN99"),
                new HostileCase("rfc9110_bws_bearer_scope_both",
                        String.join(": ", "Authorization", "Bearer scope = \"SECRETTOKEN99\""), "SECRETTOKEN99"),
                new HostileCase("rfc9110_bws_bearer_unquoted_tab",
                        String.join(": ", "Authorization", "Bearer realm\t=\tSECRETTOKEN99"), "SECRETTOKEN99"),
                new HostileCase("r2h1_auth_sgr_basic_realm", "Authorization: \u001b[31mBasic realm=\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("r2h1_auth_basic_escaped_quote", "Authorization: Basic realm=\"AA\\\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("r3h1_auth_basic_dotted_quoted", "Authorization: Basic a.b=\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("r3h1_auth_basic_dotted_unquoted", "Authorization: Basic a.b=SECRETTOKEN99", "SECRETTOKEN99"),
                new HostileCase("r3h1_auth_basic_unclosed_quoted", "Authorization: Basic realm=\"SECRETTOKEN99", "SECRETTOKEN99"),
                new HostileCase("r3h1_auth_basic_long_1100_quoted",
                        "Authorization: Basic realm=\"" + "A".repeat(1100) + "\"", "AAAAAAAAAA"),
                new HostileCase("r3c1_bare_esc_sgr_refusion", "HMAC-SHA\u001b\u001b[0m[256 mykey:SIG123456", "SIG123456"),
                // Round-1 C-2: Quoted scheme names & even-backslash quote prefixes (all 18 PoC variants)
                new HostileCase("c2_quoted_basic_id", "\"Basic\" id=\"SECRET99\"", "SECRET99"),
                new HostileCase("c2_auth_quoted_basic_realm_bws", "Authorization: \"Basic\" realm = \"SECRET99\"", "SECRET99"),
                new HostileCase("c2_quoted_bearer", "\"Bearer\" REALTOKEN99", "REALTOKEN99"),
                new HostileCase("c2_quoted_hmac", "\"HMAC-SHA256\" mykey:SECRET99", "SECRET99"),
                new HostileCase("c2_single_quoted_basic", "'Basic' dXNlcjpwYXNz", "dXNlcjpwYXNz"),
                new HostileCase("c2_even_bs_quoted_basic", "\\\\\"Basic\" SECRET99", "SECRET99"),
                new HostileCase("c2_bearer_even_bs_quote", "Bearer \\\\\"SECRET99\"", "SECRET99"),
                new HostileCase("c2_basic_even_bs_quote", "Basic \\\\\"dXNlcjpwYXNz\"", "dXNlcjpwYXNz"),
                new HostileCase("c2_v1_even_bs_quote", "v1=\\\\\"0123456789abcdef\"", "0123456789abcdef"),
                new HostileCase("c2_auth_realm_even_bs_quote", "Authorization: Basic realm=\\\\\"SECRET99\"", "SECRET99"),
                new HostileCase("c2_quoted_bearer_even_bs_quote", "\"Bearer\" \\\\\"REALTOKEN99\"", "REALTOKEN99"),
                new HostileCase("c2_single_quoted_bearer", "'Bearer' REALTOKEN99", "REALTOKEN99"),
                new HostileCase("c2_single_quoted_hmac", "'HMAC-SHA256' mykey:SECRET99", "SECRET99"),
                new HostileCase("c2_single_quoted_basic_id", "'Basic' id='SECRET99'", "SECRET99"),
                new HostileCase("c2_auth_single_quoted_basic_bws", "Authorization: 'Basic' realm = 'SECRET99'", "SECRET99"),
                new HostileCase("c2_bearer_4bs_quote", "Bearer \\\\\\\\\"SECRET99\"", "SECRET99"),
                new HostileCase("c2_v1_4bs_quote", "v1=\\\\\\\\\"0123456789abcdef\"", "0123456789abcdef"),
                new HostileCase("c2_auth_realm_4bs_quote", "Authorization: Basic realm=\\\\\\\\\"SECRET99\"", "SECRET99"),
                // Round-1 C-3: Multi-'=' & comma-separated multi-parameter smuggling
                new HostileCase("c3_auth_basic_realm_eqeq", "Authorization: Basic realm==\"SECRET99\"", "SECRET99"),
                new HostileCase("c3_basic_a_eqeq", "Basic a==\"SECRET99\"", "SECRET99"),
                new HostileCase("c3_bearer_comma_eqeq_first", "Bearer a==\"SECRET1\", b==\"SECRET2\"", "SECRET1"),
                new HostileCase("c3_bearer_comma_eqeq_second", "Bearer a==\"SECRET1\", b==\"SECRET2\"", "SECRET2"),
                new HostileCase("c3_basic_realm_bws_eqeq", "Basic realm == \"SECRET99\"", "SECRET99"),
                new HostileCase("c3_basic_realm_eqeqeq", "Basic realm===\"SECRET99\"", "SECRET99"),
                new HostileCase("c3_basic_comma_smuggle_id", "Basic realm=\"ok\", id=\"SECRET99\"", "SECRET99"),
                new HostileCase("c3_bearer_comma_smuggle_secret", "Bearer realm=\"ok\", secret=\"SECRET99\"", "SECRET99"),
                new HostileCase("c3_basic_comma_bws_smuggle_id", "Basic realm = \"ok\", id = \"SECRET99\"", "SECRET99"),
                new HostileCase("c3_auth_basic_comma_id", "Authorization: Basic realm=\"ok\", id=\"SECRET99\"", "SECRET99"),
                // Round-1 C-4: Bare-ESC control-string re-fusion, lookback blinding, and VT500 C0/DEL inside ESC/CSI
                new HostileCase("c4_bare_esc_osc_refusion", "sk_te\u001b\u001b[0m]0;x\u0007st_SECRET99", "SECRET99"),
                new HostileCase("c4_bare_esc_dcs_refusion", "sk_te\u001b\u001b[0mPx\u001b\\st_SECRET99", "SECRET99"),
                new HostileCase("c4_bare_esc_apc_refusion", "sk_te\u001b\u001b[0m_x\u001b\\st_SECRET99", "SECRET99"),
                new HostileCase("c4_bare_esc_pm_refusion", "sk_te\u001b\u001b[0m^x\u001b\\st_SECRET99", "SECRET99"),
                new HostileCase("c4_bare_esc_sos_refusion", "sk_te\u001b\u001b[0mXx\u001b\\st_SECRET99", "SECRET99"),
                new HostileCase("c4_bare_esc_nf_refusion", "sk_te\u001b\u001b[0m(Bst_SECRET99", "SECRET99"),
                new HostileCase("c4_bare_esc_dcs_pauthorization", "\u001b\u001b[0mPAuthorization: Basic realm=\"SECRET99\"", "SECRET99"),
                new HostileCase("c4_auth_nf_esc_basic_realm", "Authorization: \u001b(B Basic realm=\"SECRET99\"", "SECRET99"),
                new HostileCase("c4_vt500_del_in_csi_sk", "s\u001b[31\u007fmk_test_SECRET99", "SECRET99"),
                new HostileCase("c4_vt500_nul_in_csi_sk", "s\u001b[31\u0000mk_test_SECRET99", "SECRET99"),
                new HostileCase("c4_vt500_del_in_c1_csi_sk", "s\u009b31\u007fmk_test_SECRET99", "SECRET99"),
                new HostileCase("c4_vt500_del_in_csi_bearer", "Be\u001b[31\u007fmarer REALTOKEN99", "REALTOKEN99"),
                new HostileCase("c4_vt500_nul_in_nf_esc_sk", "s\u001b\u0000(Bk_test_SECRET99", "SECRET99"),
                new HostileCase("c4_anti_blinding_unterminated_dcs",
                        "\u001b\u001b[0mP Authorization: Ba\u001b[s\u001b[i\u001b[c SECRET99", "SECRET99"),
                // Round-2 R2-H1: Spaced multi-'=', empty comma slots, ';' and BWS param separators
                new HostileCase("r2h1_auth_basic_spaced_eqeq",
                        "Authorization: Basic realm = = \"SECRET99\"", "SECRET99"),
                new HostileCase("r2h1_basic_spaced_eqeq",
                        "Basic realm = = \"SECRET99\"", "SECRET99"),
                new HostileCase("r2h1_auth_basic_comma_spaced_eqeq",
                        "Authorization: Basic realm=\"ok\", id = = \"SECRET99\"", "SECRET99"),
                new HostileCase("r2h1_basic_empty_comma_slot",
                        "Basic realm=\"ok\", , id=\"SECRET99\"", "SECRET99"),
                new HostileCase("r2h1_basic_triple_comma",
                        "Basic realm=\"ok\",,,id=\"SECRET99\"", "SECRET99"),
                new HostileCase("r2h1_basic_semicolon_sep",
                        "Basic realm=\"ok\"; id=\"SECRET99\"", "SECRET99"),
                new HostileCase("r2h1_basic_bws_only_sep",
                        "Basic realm=\"ok\" id=\"SECRET99\"", "SECRET99"),
                new HostileCase("r2h1_basic_bws_100spaces_eq",
                        "Basic realm=\"ok\" id" + " ".repeat(100) + "= \"SECRET99\"", "SECRET99"),
                // Round-2 R2-H2: Bare-ESC + C0/DEL control-string re-fusion & >256-char bare-ESC-SGR bodies
                new HostileCase("r2h2_bare_esc_nul_osc_refusion",
                        "sk_te\u001b\u0000]0;x\u0007st_SECRET99", "SECRET99"),
                new HostileCase("r2h2_bare_esc_del_osc_refusion",
                        "sk_te\u001b\u007f]0;x\u0007st_SECRET99", "SECRET99"),
                new HostileCase("r2h2_bare_esc_nul_dcs_refusion",
                        "sk_te\u001b\u0000Pnoise\u001b\\st_SECRET99", "SECRET99"),
                new HostileCase("r2h2_auth_bare_esc_nul_dcs_basic",
                        "Authorization: \u001b\u0000Pnoise\u001b\\Basic realm=\"SECRET99\"", "SECRET99"),
                new HostileCase("r2h2_bare_esc_sgr_osc_300_chars",
                        "sk_te\u001b\u001b[0m]0;" + "x".repeat(300) + "\u0007st_SECRET99", "SECRET99"),
                new HostileCase("r2h2_bare_esc_sgr_dcs_300_chars",
                        "sk_te\u001b\u001b[0mP" + "x".repeat(300) + "\u001b\\st_SECRET99", "SECRET99"),
                new HostileCase("r2h2_anti_blinding_bare_esc_nul_dcs",
                        "\u001b\u0000P Authorization: Basic realm=\"SECRET99\"", "SECRET99")
        );

        for (HostileCase c : cases) {
            String red = PaymosRedactor.redactSecrets(c.input(), c.explicit());
            String disp = PaymosRedactor.sanitizeForDisplay(c.input(), c.explicit());
            assertFalse(red.contains(c.leak()),
                    "redactSecrets leaked '" + c.leak() + "' on " + c.name() + " -> " + red);
            assertTrue(red.contains(PaymosRedactor.REDACTED),
                    "redactSecrets missing [REDACTED] on " + c.name() + " -> " + red);
            assertEquals(red, PaymosRedactor.redactSecrets(red, c.explicit()),
                    "redactSecrets not idempotent on " + c.name());
            assertFalse(disp.contains(c.leak()),
                    "sanitizeForDisplay leaked '" + c.leak() + "' on " + c.name() + " -> " + disp);
            assertFalse(disp.contains("\u001b[R"), "CSI fusion detected on " + c.name());
        }

        for (String bomb : List.of(
                "%252525252525\u001b[31m61",
                "%2525252525\u001b[31m2561",
                "%\u001b[31m25252525252561"
        )) {
            assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets(bomb));
            assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.sanitizeForDisplay(bomb));
        }
    }

    @Test
    void preservesZeroFalsePositivesIncludingRfc9110BwsAndZeroLeakMaskKey() {
        assertEquals("\u001b[31mHello World\u001b[0m",
                PaymosRedactor.redactSecrets("\u001b[31mHello World\u001b[0m"));
        assertEquals("Hello World",
                PaymosRedactor.sanitizeForDisplay("\u001b[31mHello World\u001b[0m"));

        String styled = "\u001b[31m" + String.join("_", "sk", "test", "SECRET99") + "\u001b[0m done";
        assertEquals("\u001b[31m[REDACTED]\u001b[0m done", PaymosRedactor.redactSecrets(styled));
        assertEquals("[REDACTED] done", PaymosRedactor.sanitizeForDisplay(styled));

        assertEquals("pk_test_****", PaymosRedactor.redactSecrets("pk_test_****"));
        assertEquals("WWW-Authenticate: Basic realm=\"Paymos\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Basic realm=\"Paymos\""));
        assertEquals("WWW-Authenticate: Basic realm=\"Paymos\", charset=\"UTF-8\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Basic realm=\"Paymos\", charset=\"UTF-8\""));
        assertEquals("WWW-Authenticate: Basic realm=\"Paymos\" failed with status 401",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Basic realm=\"Paymos\" failed with status 401"));
        assertEquals("WWW-Authenticate: Basic realm = \"Paymos\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Basic realm = \"Paymos\""));
        assertEquals("WWW-Authenticate: Basic realm\t=\t\"Paymos\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Basic realm\t=\t\"Paymos\""));
        assertEquals("WWW-Authenticate: \u001b[31mBasic realm=\"Paymos\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: \u001b[31mBasic realm=\"Paymos\""));
        assertEquals("WWW-Authenticate: Bearer realm=\"paymos\", error=\"invalid_token\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Bearer realm=\"paymos\", error=\"invalid_token\""));
        assertEquals("WWW-Authenticate: Bearer realm = \"paymos\", error = \"invalid_token\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Bearer realm = \"paymos\", error = \"invalid_token\""));
        assertEquals("Proxy-Authenticate: Basic realm=\"Paymos\"",
                PaymosRedactor.redactSecrets("Proxy-Authenticate: Basic realm=\"Paymos\""));
        assertEquals("{\"scheme\":\"Bearer\",\"code\":\"ERR_401\"}",
                PaymosRedactor.redactSecrets("{\"scheme\":\"Bearer\",\"code\":\"ERR_401\"}"));
        assertEquals("Token expiration is handled automatically",
                PaymosRedactor.redactSecrets("Token expiration is handled automatically"));
        assertEquals("{\"error\":\"missing Bearer \",\"code\":\"ERR_401\"}",
                PaymosRedactor.redactSecrets("{\"error\":\"missing Bearer \",\"code\":\"ERR_401\"}"));
        assertEquals("{\"v1\":\"short\"}", PaymosRedactor.redactSecrets("{\"v1\":\"short\"}"));

        String unicode = "Übung Straße \uD83D\uDE00 Привет 支付 order-123";
        assertEquals(unicode, PaymosRedactor.redactSecrets(unicode));
        assertEquals(unicode, PaymosRedactor.sanitizeForDisplay(unicode));

        assertEquals("****", PaymosRedactor.maskKey("supersecret1234"));
        assertEquals("****", PaymosRedactor.maskKey("unprefixed_token_xyz"));
        assertEquals("pk_test_****", PaymosRedactor.maskKey("pk_test_1234567890"));
        assertEquals("sk_live_****", PaymosRedactor.maskKey(String.join("_", "sk", "live", "demo")));
        assertEquals("(not configured)", PaymosRedactor.maskKey(""));
        assertEquals("(invalid)", PaymosRedactor.maskKey("pk_test_bad\n"));

        String trunc = PaymosRedactor.redactAndTruncate("key=" + String.join("_", "pk", "test", "SECRET123456") + " tail", 14);
        assertTrue(trunc.length() <= 14);
        assertFalse(trunc.contains("SECRET"));
        assertFalse(trunc.contains("[REDAC"));
    }

    @Test
    void meetsLinearTimePerformanceOn64KbBackslashes1MiBCsiAndBwsFloods() {
        PaymosRedactor.redactSecrets("\\".repeat(1_024) + "n");
        String unit = "\u001b[B\u001b[A\u001b[m hello ";
        PaymosRedactor.redactSecrets(unit.repeat(200));

        String bs64k = "\\".repeat(64_000) + "n";
        long bestBsMs = Long.MAX_VALUE;
        for (int i = 0; i < 3; i++) {
            long t0 = System.nanoTime();
            assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets(bs64k));
            bestBsMs = Math.min(bestBsMs, (System.nanoTime() - t0) / 1_000_000L);
        }
        assertTrue(bestBsMs < 250L, "64 KB backslash run took " + bestBsMs + "ms (budget 250ms)");

        String csi1mb = unit.repeat((1_048_576 / unit.length()) + 1);
        long t0 = System.nanoTime();
        String out1mb = PaymosRedactor.redactSecrets(csi1mb);
        long csi1mbMs = (System.nanoTime() - t0) / 1_000_000L;
        assertEquals(csi1mb, out1mb);
        assertTrue(csi1mbMs < 1_000L, "1 MiB CSI flood took " + csi1mbMs + "ms (budget 1000ms)");

        Map<String, String> floods = Map.ofEntries(
                Map.entry("c3_v1_esc_eq_50k", "\u001b[v\u001b1\u001b=".repeat(50_000)),
                Map.entry("c4_bearer_colon_csiK_50k", "Bearer:\u001b[K".repeat(50_000)),
                Map.entry("c4_bearer_colon_100k", "Bearer:".repeat(100_000)),
                Map.entry("c4_basic_at_50k", "Basic:a@".repeat(50_000)),
                Map.entry("h1_wrapped_decoy_20k", "Bearer \"Bearer\" ".repeat(20_000) + "REALTOKEN99"),
                Map.entry("r2c1_hmac_csi_param_50k", "HMAC-SHA\u001b[256 ".repeat(50_000)),
                Map.entry("r3h1_auth_basic_unclosed_20k", "Authorization: Basic realm=\"".repeat(20_000)),
                Map.entry("rfc9110_bws_space_flood_50k", "Authorization: Basic realm" + " ".repeat(50_000) + "= \"S\""),
                Map.entry("c2_even_bs_16k_bearer", "Bearer " + "\\\\".repeat(8_000) + "\"SECRET99\""),
                Map.entry("c2_even_bs_16k_v1", "v1=" + "\\\\".repeat(8_000) + "\"0123456789abcdef\""),
                Map.entry("c2_even_bs_16k_param", "Authorization: Basic realm=" + "\\\\".repeat(8_000) + "\"SECRET99\""),
                Map.entry("c3_comma_param_flood_10k", "Authorization: Basic " + "a=\"x\", ".repeat(10_000)),
                Map.entry("r3c1_bare_esc_refusion_50k", "\u001b\u001b[0m[256 ".repeat(50_000)),
                Map.entry("r2h1_empty_comma_flood_20k", "Basic realm=\"ok\"" + ", ".repeat(20_000) + "id=\"SECRET99\""),
                Map.entry("r2h1_spaced_eq_flood_10k", "Authorization: Basic realm" + " = ".repeat(10_000) + "\"SECRET99\""),
                Map.entry("r2h2_unterminated_bare_esc_sgr_dcs_20k", "\u001b\u001b[0mP".repeat(20_000)),
                Map.entry("r2h2_unterminated_bare_esc_nul_osc_20k", "\u001b\u0000]".repeat(20_000)),
                Map.entry("r2h2_long_100k_bare_esc_sgr_osc", "sk_te\u001b\u001b[0m]0;" + "x".repeat(100_000) + "\u0007st_SECRET99")
        );
        for (int w = 0; w < 2; w++) {
            PaymosRedactor.redactSecrets("Bearer:\u001b[K".repeat(500));
            PaymosRedactor.redactSecrets("Authorization: Basic realm=\"".repeat(500));
        }
        for (Map.Entry<String, String> entry : floods.entrySet()) {
            long bestMs = Long.MAX_VALUE;
            String lastOut = null;
            for (int run = 0; run < 3; run++) {
                long start = System.nanoTime();
                lastOut = PaymosRedactor.redactSecrets(entry.getValue());
                bestMs = Math.min(bestMs, (System.nanoTime() - start) / 1_000_000L);
            }
            long budgetMs = entry.getValue().length() >= 750_000 ? 500L : 250L;
            assertTrue(bestMs < budgetMs,
                    "Flood benchmark " + entry.getKey() + " took " + bestMs + "ms (budget " + budgetMs + "ms)");
            if ("h1_wrapped_decoy_20k".equals(entry.getKey())) {
                assertFalse(lastOut.contains("REALTOKEN99"), "h1_wrapped_decoy_20k leaked REALTOKEN99");
            }
            if (entry.getKey().startsWith("c2_even_bs_16k_")) {
                assertFalse(lastOut.contains("SECRET99"), entry.getKey() + " leaked SECRET99");
                assertFalse(lastOut.contains("0123456789abcdef"), entry.getKey() + " leaked hex");
                assertTrue(bestMs < 50L, entry.getKey() + " took " + bestMs + "ms (budget 50ms)");
            }
            if ("r2h1_empty_comma_flood_20k".equals(entry.getKey())
                    || "r2h1_spaced_eq_flood_10k".equals(entry.getKey())
                    || "r2h2_long_100k_bare_esc_sgr_osc".equals(entry.getKey())) {
                assertFalse(lastOut.contains("SECRET99"), entry.getKey() + " leaked SECRET99");
            }
        }
    }

    @Test
    void problemDetailsEnforcesHeadersAndRedactsSecrets() {
        Map<String, String> headers = PaymosProblemDetails.responseHeaders();
        assertEquals("application/problem+json; charset=utf-8", headers.get("Content-Type"));
        assertEquals("nosniff", headers.get("X-Content-Type-Options"));
        assertEquals("no-store", headers.get("Cache-Control"));

        String secret = String.join("_", "sk", "test", "topsecret99");
        PaymosProblemDetails err = PaymosProblemDetails.localError(
                401,
                "invalid_signature",
                "Auth Error",
                "Failed with " + secret,
                secret
        );
        String json = err.toJson();
        assertFalse(json.contains(secret));
        assertTrue(json.contains(PaymosRedactor.REDACTED));
        assertTrue(json.contains("https://paymos.io/docs/errors/codes#invalid_signature"));
    }
}
