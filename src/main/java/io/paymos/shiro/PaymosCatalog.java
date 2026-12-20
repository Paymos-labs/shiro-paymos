package io.paymos.shiro;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Immutable Paymos Merchant API v1 canonical constants, invoice lifecycle statuses with monotonic
 * transition enforcement, 18 webhook event types, asset and network catalogs (including signed
 * non-EVM {@code chain_id} values), and 45 ISO 4217 fiat currency minor-unit definitions.
 *
 * <p>Paymos is a custodial crypto payment processor with unified double-entry merchant balances
 * per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or KYB
 * gating Sandbox or Production at sign-up. It accepts 4 stablecoins ({@code USDT}, {@code USDC},
 * {@code USD1}, {@code DAI}; 2 invoice decimal places) and 1 gold-backed asset ({@code XAUT};
 * 6 invoice decimal places, strictly separate from stablecoins) across 13 mainnet invoice deposit
 * networks (11 Payment Channel and withdrawal networks; {@code NEAR} and {@code SUI} are
 * deposit-only), invoicing in 45 ISO 4217 fiat currencies or supported crypto assets, with a 1.0%
 * standard incoming processing fee (down to 0.3% on request for high-volume merchants) and 0%
 * Paymos withdrawal commission (disclosed subsidised network fee only).
 */
public final class PaymosCatalog {

    /** Single shared Merchant API origin for both Production and Sandbox (selected by API key prefix). */
    public static final String API_BASE_URL = "https://api.paymos.io";

    /** Canonical Merchant API hostname. */
    public static final String API_HOST = "api.paymos.io";

    /** Paymos Merchant Dashboard origin. */
    public static final String DASHBOARD_URL = "https://app.paymos.io";

    /** Canonical Hosted Checkout URL prefix ({@code https://checkout.paymos.io/invoice/{invoice_id}}). */
    public static final String CHECKOUT_BASE_URL = "https://checkout.paymos.io/invoice/";

    /** Canonical short Hosted Checkout URL prefix ({@code https://pay.paymos.io/i/{invoice_id}}). */
    public static final String SHORT_CHECKOUT_BASE_URL = "https://pay.paymos.io/i/";

    /** Canonical Paymos RFC 9457 error documentation base URL. */
    public static final String ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes";

    /** Canonical HTTP Authorization header name. */
    public static final String AUTHORIZATION_HEADER = "Authorization";

    /** Canonical Authorization scheme prefix ({@code HMAC-SHA256 {api_key}:{base64}}). */
    public static final String AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 ";

    /** Canonical request Unix timestamp HTTP header name. */
    public static final String REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp";

    /** Canonical webhook signature HTTP header name. */
    public static final String WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Library semantic version matching {@code pom.xml}. */
    public static final String LIBRARY_VERSION = "1.0.0";

    /** Canonical User-Agent header value (prefixed with {@code paymos-} per contract). */
    public static final String USER_AGENT = "paymos-shiro/" + LIBRARY_VERSION;

    /** Maximum positive Unix timestamp in seconds accepted by request signing and webhooks (12 digits). */
    public static final long MAX_UNIX_TIMESTAMP = 999_999_999_999L;

    /** Default webhook replay protection tolerance window in seconds (5 minutes). */
    public static final long DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300L;

    /** Minimum allowed webhook replay tolerance window in seconds (0 = exact timestamp match). */
    public static final long MIN_WEBHOOK_TOLERANCE_SECONDS = 0L;

    /** Maximum allowed webhook replay tolerance window in seconds (24 hours). */
    public static final long MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400L;

    /** Default webhook payload size limit in bytes (1 MiB). */
    public static final int DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1024 * 1024;

    /** Hard ceiling for raw webhook payload verification in bytes (1 MiB). */
    public static final int MAX_WEBHOOK_PAYLOAD_BYTES = 1024 * 1024;

    /** Maximum accepted {@code X-Webhook-Signature} header size in UTF-8 bytes. */
    public static final int MAX_WEBHOOK_HEADER_BYTES = 4096;

    /** Maximum RFC 9457 error body size in bytes (1 MiB). */
    public static final int MAX_PROBLEM_BODY_BYTES = 1024 * 1024;

    /** Standard incoming processing fee percentage. */
    public static final String STANDARD_INCOMING_FEE_PERCENT = "1.0";

    /** High-volume incoming processing fee percentage available on request. */
    public static final String HIGH_VOLUME_INCOMING_FEE_PERCENT = "0.3";

    /** Paymos withdrawal commission percentage (disclosed subsidised network fee only). */
    public static final String PAYMOS_WITHDRAWAL_COMMISSION_PERCENT = "0";

    /** Signed chain ID for TON mainnet ({@code -239}). */
    public static final long CHAIN_ID_TON = -239L;

    /** Signed chain ID for TON testnet ({@code -3}). */
    public static final long CHAIN_ID_TON_TESTNET = -3L;

    /** Signed chain ID for Solana mainnet ({@code -2}). */
    public static final long CHAIN_ID_SOL = -2L;

    /** Signed chain ID for NEAR mainnet ({@code -15}, deposit-only). */
    public static final long CHAIN_ID_NEAR = -15L;

    /** Signed chain ID for Sui mainnet ({@code -21}, deposit-only). */
    public static final long CHAIN_ID_SUI = -21L;

    private static final Pattern STRICT_DECIMAL_PATTERN =
            Pattern.compile("\\A(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?\\z");

    /** Exact 9 canonical Paymos wire invoice lifecycle statuses. */
    public enum InvoiceStatus {
        /** Invoice created; waiting for payer to select asset and network. */
        AWAITING_CLIENT("awaiting_client", "Awaiting client", false, false, 0),
        /** Deposit address assigned; waiting for incoming on-chain transfer. */
        AWAITING_PAYMENT("awaiting_payment", "Awaiting payment", false, false, 1),
        /** On-chain transfer detected; waiting for network confirmations. */
        CONFIRMING("confirming", "Confirming", false, false, 2),
        /** Partial payment received; invoice still accepts remaining amount before deadline. */
        UNDERPAID_WAITING("underpaid_waiting", "Underpaid (waiting)", false, false, 2),
        /** Invoice paid in full and credited to the merchant balance. */
        PAID("paid", "Paid", true, true, 3),
        /** Invoice overpaid and credited in full to the merchant balance. */
        PAID_OVER("paid_over", "Paid (overpaid)", true, true, 3),
        /** Invoice deadline elapsed with less than the expected amount received. */
        UNDERPAID("underpaid", "Underpaid", true, false, 3),
        /** Invoice deadline elapsed with no qualifying payment confirmed. */
        EXPIRED("expired", "Expired", true, false, 3),
        /** Invoice cancelled by the merchant before settlement. */
        CANCELLED("cancelled", "Cancelled", true, false, 3);

        private final String wireValue;
        private final String displayLabel;
        private final boolean terminal;
        private final boolean paid;
        private final int lifecycleRank;

        InvoiceStatus(String wireValue, String displayLabel, boolean terminal, boolean paid, int lifecycleRank) {
            this.wireValue = wireValue;
            this.displayLabel = displayLabel;
            this.terminal = terminal;
            this.paid = paid;
            this.lifecycleRank = lifecycleRank;
        }

        /**
         * Returns the exact lowercase snake_case wire value emitted by the Paymos API.
         *
         * @return canonical lowercase wire status string
         */
        public String wireValue() {
            return wireValue;
        }

        /**
         * Returns a clean human-readable display label.
         *
         * @return display label
         */
        public String displayLabel() {
            return displayLabel;
        }

        /**
         * Returns {@code true} if this status represents a terminal invoice state.
         *
         * @return {@code true} for {@link #PAID}, {@link #PAID_OVER}, {@link #UNDERPAID},
         *         {@link #EXPIRED}, or {@link #CANCELLED}
         */
        public boolean isTerminal() {
            return terminal;
        }

        /**
         * Returns {@code true} if this status represents a settled paid state ({@link #PAID} or {@link #PAID_OVER}).
         *
         * @return {@code true} when paid
         */
        public boolean isPaid() {
            return paid;
        }

        /**
         * Returns the monotonic lifecycle phase rank ({@code 0..3}).
         *
         * @return integer lifecycle phase rank
         */
        public int lifecycleRank() {
            return lifecycleRank;
        }

        /**
         * Returns {@code true} if moving from {@code current} to {@code next} is a valid monotonic
         * invoice lifecycle transition. Identical states are idempotent; terminal states never
         * transition to any other state; open states never regress to an earlier phase.
         *
         * @param current current invoice status
         * @param next candidate next invoice status
         * @return {@code true} if the monotonic transition is permitted
         */
        public static boolean canTransition(InvoiceStatus current, InvoiceStatus next) {
            if (current == null || next == null) {
                return false;
            }
            if (current == next) {
                return true;
            }
            if (current.isTerminal()) {
                return false;
            }
            return next.lifecycleRank >= current.lifecycleRank;
        }

        /**
         * Parses a wire status value strictly by exact lowercase canonical value.
         *
         * @param value candidate wire status string
         * @return matching {@link InvoiceStatus}, or {@code null} if unrecognized
         */
        public static InvoiceStatus fromWireValue(String value) {
            if (!isCleanToken(value) || value.isBlank()) {
                return null;
            }
            String trimmed = value.trim();
            for (InvoiceStatus status : values()) {
                if (status.wireValue.equals(trimmed)) {
                    return status;
                }
            }
            return null;
        }
    }

    /** Exact 18 canonical Paymos webhook event types (9 invoice, 6 withdrawal, 3 payment channel deposit). */
    public enum WebhookEventType {
        /** Invoice transitioned to {@code awaiting_payment}. */
        INVOICE_AWAITING_PAYMENT("invoice.awaiting_payment", "invoice"),
        /** On-chain invoice transfer detected and confirming. */
        INVOICE_CONFIRMING("invoice.confirming", "invoice"),
        /** Partial payment received; invoice waiting for remaining balance. */
        INVOICE_UNDERPAID_WAITING("invoice.underpaid_waiting", "invoice"),
        /** Invoice paid in full and credited. */
        INVOICE_PAID("invoice.paid", "invoice"),
        /** Invoice overpaid and credited in full. */
        INVOICE_PAID_OVER("invoice.paid_over", "invoice"),
        /** Invoice closed underpaid at deadline. */
        INVOICE_UNDERPAID("invoice.underpaid", "invoice"),
        /** Invoice expired without qualifying payment. */
        INVOICE_EXPIRED("invoice.expired", "invoice"),
        /** Invoice cancelled before settlement. */
        INVOICE_CANCELLED("invoice.cancelled", "invoice"),
        /** Late payment credited after invoice closed as {@code expired} or {@code underpaid}. */
        INVOICE_PAID_LATE("invoice.paid_late", "invoice"),
        /** Merchant withdrawal created. */
        WITHDRAWAL_CREATED("withdrawal.created", "withdrawal"),
        /** Merchant withdrawal broadcast and observed on-chain. */
        WITHDRAWAL_PROCESSING("withdrawal.processing", "withdrawal"),
        /** Merchant withdrawal confirmed and completed on-chain. */
        WITHDRAWAL_COMPLETED("withdrawal.completed", "withdrawal"),
        /** Merchant withdrawal failed and reserved funds returned. */
        WITHDRAWAL_FAILED("withdrawal.failed", "withdrawal"),
        /** Merchant withdrawal cancelled and reserved funds returned. */
        WITHDRAWAL_CANCELLED("withdrawal.cancelled", "withdrawal"),
        /** Previously completed withdrawal rewound by a chain reorganization. */
        WITHDRAWAL_COMPLETION_REWOUND("withdrawal.completion_rewound", "withdrawal"),
        /** Payment Channel deposit detected and awaiting confirmations. */
        PAYMENT_CHANNEL_DEPOSIT_CONFIRMING("payment_channel.deposit.confirming", "payment_channel"),
        /** Unconfirmed Payment Channel deposit displaced by a chain reorganization. */
        PAYMENT_CHANNEL_DEPOSIT_REORGED("payment_channel.deposit.reorged", "payment_channel"),
        /** Payment Channel deposit confirmed and credited to the merchant balance. */
        PAYMENT_CHANNEL_DEPOSIT_CONFIRMED("payment_channel.deposit.confirmed", "payment_channel");

        private final String wireValue;
        private final String category;

        WebhookEventType(String wireValue, String category) {
            this.wireValue = wireValue;
            this.category = category;
        }

        /**
         * Returns the exact canonical wire event type string.
         *
         * @return canonical wire event type
         */
        public String wireValue() {
            return wireValue;
        }

        /**
         * Returns the resource category ({@code invoice}, {@code withdrawal}, or {@code payment_channel}).
         *
         * @return resource category
         */
        public String category() {
            return category;
        }

        /**
         * Parses a canonical webhook event type strictly by exact lowercase wire value.
         *
         * @param value candidate wire event type string
         * @return matching {@link WebhookEventType}, or {@code null} if unrecognized
         */
        public static WebhookEventType fromWireValue(String value) {
            if (!isCleanToken(value) || value.isBlank()) {
                return null;
            }
            String trimmed = value.trim();
            for (WebhookEventType type : values()) {
                if (type.wireValue.equals(trimmed)) {
                    return type;
                }
            }
            return null;
        }
    }

    /**
     * Supported Paymos settlement crypto asset metadata.
     *
     * @param symbol canonical uppercase asset symbol ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI}, or {@code XAUT})
     * @param category asset category ({@code Stablecoin} or {@code Gold-backed asset})
     * @param invoiceDecimals maximum invoice decimal precision ({@code 2} for stablecoins, {@code 6} for {@code XAUT})
     * @param description human-readable asset description
     */
    public record SupportedAsset(String symbol, String category, int invoiceDecimals, String description) {
        /**
         * Validates non-null asset metadata fields.
         *
         * @param symbol canonical uppercase asset symbol
         * @param category asset category
         * @param invoiceDecimals maximum invoice decimal precision
         * @param description human-readable asset description
         */
        public SupportedAsset {
            Objects.requireNonNull(symbol, "symbol");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /**
     * Supported Paymos mainnet blockchain network metadata.
     *
     * @param code canonical uppercase network wire code (for example {@code TRC20}, {@code TON}, {@code SOL})
     * @param displayName human-readable network name
     * @param chainId signed chain ID used on Paymos wire contracts (negative for {@code TON}, {@code SOL}, {@code NEAR}, {@code SUI})
     * @param invoiceDepositsEnabled {@code true} if invoice deposits are enabled on this network
     * @param paymentChannelsEnabled {@code true} if Payment Channels are enabled on this network
     * @param withdrawalsEnabled {@code true} if merchant withdrawals are enabled on this network
     */
    public record SupportedNetwork(
            String code,
            String displayName,
            long chainId,
            boolean invoiceDepositsEnabled,
            boolean paymentChannelsEnabled,
            boolean withdrawalsEnabled
    ) {
        /**
         * Validates non-null network metadata fields.
         *
         * @param code canonical uppercase network wire code
         * @param displayName human-readable network name
         * @param chainId signed chain ID used on Paymos wire contracts
         * @param invoiceDepositsEnabled {@code true} if invoice deposits are enabled
         * @param paymentChannelsEnabled {@code true} if Payment Channels are enabled
         * @param withdrawalsEnabled {@code true} if withdrawals are enabled
         */
        public SupportedNetwork {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(displayName, "displayName");
        }

        /**
         * Returns {@code true} for deposit-only networks ({@code NEAR}, {@code SUI}).
         *
         * @return {@code true} if deposit-only
         */
        public boolean isDepositOnly() {
            return invoiceDepositsEnabled && !paymentChannelsEnabled && !withdrawalsEnabled;
        }
    }

    /** The 4 supported stablecoins (2 invoice decimal places). */
    public static final List<String> STABLECOINS = List.of("USDT", "USDC", "USD1", "DAI");

    /** The 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins). */
    public static final List<String> GOLD_BACKED_ASSETS = List.of("XAUT");

    /** All 5 supported settlement assets: 4 stablecoins (2dp) and 1 gold-backed asset ({@code XAUT}, 6dp). */
    public static final List<SupportedAsset> SUPPORTED_ASSETS = List.of(
            new SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
            new SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
            new SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
            new SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
            new SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed asset)")
    );

    /** Invoice decimal precision for each of the 5 supported crypto assets. */
    public static final Map<String, Integer> CRYPTO_ASSET_DECIMALS = Map.of(
            "USDT", 2,
            "USDC", 2,
            "USD1", 2,
            "DAI", 2,
            "XAUT", 6
    );

    /** All 13 supported mainnet invoice deposit networks (11 Payment Channel and withdrawal networks). */
    public static final List<SupportedNetwork> SUPPORTED_NETWORKS = List.of(
            new SupportedNetwork("TRC20", "Tron", 728_126_428L, true, true, true),
            new SupportedNetwork("ERC20", "Ethereum", 1L, true, true, true),
            new SupportedNetwork("BEP20", "BNB Smart Chain", 56L, true, true, true),
            new SupportedNetwork("POLYGON", "Polygon", 137L, true, true, true),
            new SupportedNetwork("ARBITRUM", "Arbitrum", 42_161L, true, true, true),
            new SupportedNetwork("OPTIMISM", "Optimism", 10L, true, true, true),
            new SupportedNetwork("BASE", "Base", 8_453L, true, true, true),
            new SupportedNetwork("TON", "TON", CHAIN_ID_TON, true, true, true),
            new SupportedNetwork("AVAX", "Avalanche", 43_114L, true, true, true),
            new SupportedNetwork("SOL", "Solana", CHAIN_ID_SOL, true, true, true),
            new SupportedNetwork("NEAR", "NEAR", CHAIN_ID_NEAR, true, false, false),
            new SupportedNetwork("SUI", "Sui", CHAIN_ID_SUI, true, false, false),
            new SupportedNetwork("PLASMA", "Plasma", 9_745L, true, true, true)
    );

    /** Canonical wire codes of all 13 mainnet invoice deposit networks. */
    public static final List<String> INVOICE_DEPOSIT_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet Payment Channel networks ({@code NEAR} and {@code SUI} excluded). */
    public static final List<String> PAYMENT_CHANNEL_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet withdrawal networks ({@code NEAR} and {@code SUI} excluded). */
    public static final List<String> WITHDRAWAL_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "PLASMA"
    );

    /** Deposit-only networks that do not support Payment Channels or withdrawals ({@code NEAR} and {@code SUI}). */
    public static final List<String> DEPOSIT_ONLY_NETWORKS = List.of("NEAR", "SUI");

    /** Known Paymos signed {@code chain_id} values mapped to canonical network wire codes (including negative non-EVM chain IDs). */
    public static final Map<Long, String> CHAIN_ID_TO_NETWORK;

    static {
        Map<Long, String> chains = new LinkedHashMap<>();
        for (SupportedNetwork net : SUPPORTED_NETWORKS) {
            chains.put(net.chainId(), net.code());
        }
        chains.put(CHAIN_ID_TON_TESTNET, "TON");
        CHAIN_ID_TO_NETWORK = Collections.unmodifiableMap(chains);
    }

    /** Supported server-calculated refund modes ({@code full} and {@code overpayment}). */
    public static final List<String> REFUND_MODES = List.of("full", "overpayment");

    /** All 45 supported ISO 4217 fiat invoicing currencies mapped to exact minor-unit decimal precision. */
    public static final Map<String, Integer> FIAT_CURRENCIES;

    static {
        Map<String, Integer> fiats = new LinkedHashMap<>();
        String[] twoDecimal = {
                "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
                "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
                "RUB", "UAH", "GEL",
                "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
                "BRL", "MXN", "ARS",
                "TRY", "AED", "ILS", "NGN", "ZAR",
                "BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
        };
        for (String code : twoDecimal) {
            fiats.put(code, 2);
        }
        for (String code : new String[]{"JPY", "KRW", "VND", "CLP"}) {
            fiats.put(code, 0);
        }
        for (String code : new String[]{"BHD", "KWD"}) {
            fiats.put(code, 3);
        }
        FIAT_CURRENCIES = Collections.unmodifiableMap(fiats);
    }

    /** Canonical invoice webhook event types (9). */
    public static final List<String> INVOICE_WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late"
    );

    /** Canonical withdrawal webhook event types (6). */
    public static final List<String> WITHDRAWAL_WEBHOOK_EVENTS = List.of(
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound"
    );

    /** Canonical payment channel deposit webhook event types (3). */
    public static final List<String> PAYMENT_CHANNEL_WEBHOOK_EVENTS = List.of(
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    /** All 18 canonical Paymos webhook event types. */
    public static final List<String> WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late",
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound",
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    /** Canonical HTTP status to contract error category mapping from {@code contract.json}. */
    public static final Map<Integer, String> HTTP_ERROR_CATEGORIES = Map.of(
            400, "validation",
            401, "authentication",
            403, "permission",
            404, "not_found",
            409, "conflict",
            410, "gone",
            429, "rate_limit",
            500, "server",
            503, "unavailable"
    );

    private static final Set<String> STABLECOIN_SET = Set.copyOf(STABLECOINS);
    private static final Set<String> GOLD_BACKED_SET = Set.copyOf(GOLD_BACKED_ASSETS);
    private static final Set<String> INVOICE_DEPOSIT_NETWORK_SET = Set.copyOf(INVOICE_DEPOSIT_NETWORKS);
    private static final Set<String> PAYMENT_CHANNEL_NETWORK_SET = Set.copyOf(PAYMENT_CHANNEL_NETWORKS);
    private static final Set<String> WITHDRAWAL_NETWORK_SET = Set.copyOf(WITHDRAWAL_NETWORKS);
    private static final Set<String> DEPOSIT_ONLY_NETWORK_SET = Set.copyOf(DEPOSIT_ONLY_NETWORKS);
    private static final Set<String> REFUND_MODE_SET = Set.copyOf(REFUND_MODES);
    private static final Set<String> WEBHOOK_EVENT_SET = Set.copyOf(WEBHOOK_EVENTS);

    private PaymosCatalog() {
    }

    /**
     * Returns {@code true} if {@code symbol} is one of the 4 supported stablecoins (never {@code XAUT}).
     *
     * @param symbol candidate asset symbol
     * @return {@code true} if stablecoin
     */
    public static boolean isStablecoin(String symbol) {
        return isCleanToken(symbol) && STABLECOIN_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code symbol} is the gold-backed asset {@code XAUT}.
     *
     * @param symbol candidate asset symbol
     * @return {@code true} if {@code XAUT}
     */
    public static boolean isGoldBackedAsset(String symbol) {
        return isCleanToken(symbol) && GOLD_BACKED_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code symbol} is one of the 5 supported Paymos crypto settlement assets.
     *
     * @param symbol candidate asset symbol
     * @return {@code true} if supported crypto asset
     */
    public static boolean isCryptoAsset(String symbol) {
        return isCleanToken(symbol) && CRYPTO_ASSET_DECIMALS.containsKey(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code code} is one of the 45 supported ISO 4217 fiat invoicing currencies.
     *
     * @param code candidate fiat currency code
     * @return {@code true} if supported fiat currency
     */
    public static boolean isFiatCurrency(String code) {
        return isCleanToken(code) && FIAT_CURRENCIES.containsKey(code.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code code} is a supported Paymos invoice currency (45 fiats, 4 stablecoins, or {@code XAUT}).
     *
     * @param code candidate currency code
     * @return {@code true} if supported invoice currency
     */
    public static boolean isSupportedInvoiceCurrency(String code) {
        return isCryptoAsset(code) || isFiatCurrency(code);
    }

    /**
     * Classifies a currency symbol into {@code "stablecoin"}, {@code "gold_backed"}, {@code "fiat"}, or {@code "other"},
     * keeping the 4 stablecoins ({@code USDT, USDC, USD1, DAI}) strictly separate from gold-backed {@code XAUT}.
     *
     * @param currency currency or asset symbol
     * @return canonical asset class label
     */
    public static String assetClassOf(String currency) {
        if (isStablecoin(currency)) {
            return "stablecoin";
        }
        if (isGoldBackedAsset(currency)) {
            return "gold_backed";
        }
        if (isFiatCurrency(currency)) {
            return "fiat";
        }
        return "other";
    }

    /**
     * Normalizes a supported invoice currency code to uppercase after strict validation.
     *
     * @param currency currency code to normalize
     * @return normalized uppercase currency code
     */
    public static String normalizeCurrency(String currency) {
        getCurrencyDecimals(currency);
        return currency.trim().toUpperCase(Locale.ROOT);
    }

    /**
     * Normalizes a supported Paymos crypto asset symbol ({@code USDT, USDC, USD1, DAI, XAUT}) to uppercase.
     *
     * @param currency crypto asset symbol
     * @return normalized uppercase crypto asset symbol
     */
    public static String normalizeCryptoAsset(String currency) {
        if (!isCryptoAsset(currency)) {
            throw new IllegalArgumentException(
                    "Unsupported Paymos crypto asset; expected USDT, USDC, USD1, DAI, or XAUT.");
        }
        return currency.trim().toUpperCase(Locale.ROOT);
    }

    /**
     * Returns the exact maximum decimal places ({@code 0}, {@code 2}, {@code 3}, or {@code 6}) for a supported currency.
     *
     * @param currency supported crypto asset or ISO 4217 fiat currency code
     * @return exact maximum decimal places
     */
    public static int getCurrencyDecimals(String currency) {
        if (currency == null) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        if (PaymosRedactor.containsControlChar(currency) || PaymosRedactor.containsUnpairedSurrogate(currency)) {
            throw new IllegalArgumentException(
                    "Currency code must not contain control characters or unpaired surrogates.");
        }
        if (currency.isBlank()) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        String normalized = currency.trim().toUpperCase(Locale.ROOT);
        Integer crypto = CRYPTO_ASSET_DECIMALS.get(normalized);
        if (crypto != null) {
            return crypto;
        }
        Integer fiat = FIAT_CURRENCIES.get(normalized);
        if (fiat != null) {
            return fiat;
        }
        throw new IllegalArgumentException("Unsupported Paymos currency.");
    }

    /**
     * Returns {@code true} if {@code value} is a canonical non-negative decimal string with up to 18 decimal places
     * (no leading zeros, no sign prefix, no scientific notation, no whitespace or control characters).
     *
     * @param value candidate decimal string
     * @return {@code true} if valid canonical decimal amount string
     */
    public static boolean isValidDecimalAmountString(String value) {
        return isCleanToken(value) && STRICT_DECIMAL_PATTERN.matcher(value).matches();
    }

    /**
     * Validates a positive canonical decimal invoice amount against the currency's exact minor-unit limit.
     *
     * @param rawAmount raw decimal amount string
     * @param currency supported currency code
     * @return validated trimmed canonical decimal string
     */
    public static String validateInvoiceAmount(String rawAmount, String currency) {
        int maxDecimals = getCurrencyDecimals(currency);
        if (rawAmount == null) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        if (PaymosRedactor.containsControlChar(rawAmount) || PaymosRedactor.containsUnpairedSurrogate(rawAmount)) {
            throw new IllegalArgumentException(
                    "Invoice amount must not contain control characters or unpaired surrogates.");
        }
        if (rawAmount.isBlank()) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        String trimmed = rawAmount.trim();
        if (!STRICT_DECIMAL_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    "Amount must be a canonical positive decimal number without leading zeros (for example 10.00).");
        }
        int dot = trimmed.indexOf('.');
        int decimals = dot < 0 ? 0 : trimmed.length() - dot - 1;
        if (decimals > maxDecimals) {
            throw new IllegalArgumentException(
                    "Currency " + currency.trim().toUpperCase(Locale.ROOT)
                            + " supports at most " + maxDecimals + " decimal places.");
        }
        BigDecimal parsed = new BigDecimal(trimmed);
        if (parsed.compareTo(BigDecimal.ZERO) <= 0) {
            throw new IllegalArgumentException("Invoice amount must be greater than zero.");
        }
        return trimmed;
    }

    /**
     * Validates and formats an invoice amount with exact currency minor-unit padding.
     *
     * @param rawAmount raw decimal amount string
     * @param currency supported currency code
     * @return formatted amount and uppercase currency symbol
     */
    public static String formatInvoiceAmount(String rawAmount, String currency) {
        String validAmount = validateInvoiceAmount(rawAmount, currency);
        int decimals = getCurrencyDecimals(currency);
        String normalizedCurrency = currency.trim().toUpperCase(Locale.ROOT);
        BigDecimal scaled = new BigDecimal(validAmount).setScale(decimals, RoundingMode.UNNECESSARY);
        return scaled.toPlainString() + " " + normalizedCurrency;
    }

    /**
     * Returns {@code true} if {@code network} is one of the 13 supported invoice deposit networks.
     *
     * @param network candidate network wire code
     * @return {@code true} if supported deposit network
     */
    public static boolean isInvoiceDepositNetwork(String network) {
        return isCleanToken(network) && INVOICE_DEPOSIT_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code network} is one of the 11 supported Payment Channel networks.
     *
     * @param network candidate network wire code
     * @return {@code true} if supported Payment Channel network
     */
    public static boolean isPaymentChannelNetwork(String network) {
        return isCleanToken(network) && PAYMENT_CHANNEL_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code network} is one of the 11 supported withdrawal networks.
     *
     * @param network candidate network wire code
     * @return {@code true} if supported withdrawal network
     */
    public static boolean isWithdrawalNetwork(String network) {
        return isCleanToken(network) && WITHDRAWAL_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code network} is a deposit-only network ({@code NEAR} or {@code SUI}).
     *
     * @param network candidate network wire code
     * @return {@code true} if deposit-only
     */
    public static boolean isDepositOnlyNetwork(String network) {
        return isCleanToken(network) && DEPOSIT_ONLY_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code chainId} is a recognized Paymos chain ID, including negative non-EVM
     * chain IDs ({@code -239} TON, {@code -3} TON testnet, {@code -2} SOL, {@code -15} NEAR, {@code -21} SUI).
     *
     * @param chainId signed chain ID from a Paymos wire payload
     * @return {@code true} if recognized
     */
    public static boolean isKnownChainId(long chainId) {
        return CHAIN_ID_TO_NETWORK.containsKey(chainId);
    }

    /**
     * Returns {@code true} if {@code chainId} belongs to a deposit-only network ({@code -15} NEAR or {@code -21} SUI).
     *
     * @param chainId signed chain ID
     * @return {@code true} if deposit-only
     */
    public static boolean isDepositOnlyChainId(long chainId) {
        return chainId == CHAIN_ID_NEAR || chainId == CHAIN_ID_SUI;
    }

    /**
     * Resolves a known Paymos signed {@code chain_id} to its canonical network wire code, or {@code null} if unknown.
     *
     * @param chainId signed chain ID
     * @return canonical uppercase network code, or {@code null}
     */
    public static String networkForChainId(long chainId) {
        return CHAIN_ID_TO_NETWORK.get(chainId);
    }

    /**
     * Returns {@code true} if {@code chainId} matches the specified network wire code.
     *
     * @param chainId signed chain ID
     * @param network network wire code
     * @return {@code true} when consistent
     */
    public static boolean chainIdMatchesNetwork(long chainId, String network) {
        if (!isCleanToken(network) || network.isBlank()) {
            return false;
        }
        String resolved = CHAIN_ID_TO_NETWORK.get(chainId);
        return resolved != null && resolved.equals(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Normalizes and validates one of the 11 Payment Channel / withdrawal networks, rejecting {@code NEAR} and {@code SUI}.
     *
     * @param network candidate network code
     * @return normalized uppercase network code
     */
    public static String normalizePaymentChannelNetwork(String network) {
        if (!isCleanToken(network) || network.isBlank()) {
            throw new IllegalArgumentException("Payment Channel network is required.");
        }
        String normalized = network.trim().toUpperCase(Locale.ROOT);
        if (DEPOSIT_ONLY_NETWORK_SET.contains(normalized)) {
            throw new IllegalArgumentException(
                    "Network " + normalized + " is deposit-only and does not support Payment Channels or withdrawals.");
        }
        if (!PAYMENT_CHANNEL_NETWORK_SET.contains(normalized)) {
            throw new IllegalArgumentException("Unsupported Paymos Payment Channel network.");
        }
        return normalized;
    }

    /**
     * Returns {@code true} if {@code mode} is a supported Paymos refund mode ({@code full} or {@code overpayment}).
     *
     * @param mode candidate refund mode
     * @return {@code true} if supported
     */
    public static boolean isRefundMode(String mode) {
        return isCleanToken(mode) && REFUND_MODE_SET.contains(mode.trim().toLowerCase(Locale.ROOT));
    }

    /**
     * Normalizes and validates a canonical Paymos refund mode ({@code full} or {@code overpayment}).
     *
     * @param mode candidate refund mode
     * @return normalized lowercase refund mode
     */
    public static String normalizeRefundMode(String mode) {
        if (!isRefundMode(mode)) {
            throw new IllegalArgumentException("Refund mode must be 'full' or 'overpayment'.");
        }
        return mode.trim().toLowerCase(Locale.ROOT);
    }

    /**
     * Returns {@code true} if {@code eventType} is one of the 18 canonical Paymos webhook event types.
     *
     * @param eventType candidate event type string
     * @return {@code true} if canonical
     */
    public static boolean isWebhookEventType(String eventType) {
        return isCleanToken(eventType) && WEBHOOK_EVENT_SET.contains(eventType.trim());
    }

    /**
     * Validates the canonical {@code invoice.paid_late} domain invariant: terminal {@code status}
     * MUST remain {@code "expired"} or {@code "underpaid"} (never {@code "paid"} or {@code "paid_over"})
     * and {@code paid_late_at} MUST be a positive Unix timestamp.
     *
     * @param status wire status string
     * @param paidLateAt late-payment Unix timestamp in seconds
     * @return {@code true} if the {@code invoice.paid_late} state is valid
     */
    public static boolean isValidPaidLateState(String status, Long paidLateAt) {
        if (paidLateAt == null || paidLateAt <= 0L || paidLateAt > MAX_UNIX_TIMESTAMP) {
            return false;
        }
        InvoiceStatus parsed = InvoiceStatus.fromWireValue(status);
        return parsed == InvoiceStatus.EXPIRED || parsed == InvoiceStatus.UNDERPAID;
    }

    /**
     * Maps an HTTP status code to its canonical Paymos contract error category, or {@code null} if unmapped.
     *
     * @param httpStatus HTTP status code
     * @return canonical error category or {@code null}
     */
    public static String httpErrorCategory(int httpStatus) {
        return HTTP_ERROR_CATEGORIES.get(httpStatus);
    }

    private static boolean isCleanToken(String value) {
        return value != null
                && !PaymosRedactor.containsControlChar(value)
                && !PaymosRedactor.containsUnpairedSurrogate(value);
    }
}
