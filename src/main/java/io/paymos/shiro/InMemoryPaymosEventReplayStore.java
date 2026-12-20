package io.paymos.shiro;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

/**
 * Thread-safe bounded FIFO/TTL {@link PaymosEventReplayStore} keyed by
 * {@code <live|test>:<event_id>}.
 *
 * <p>Protects JVM memory against unbounded growth by capping entries at {@code maxEntries}
 * with O(1) amortized acquisition (per-key expiry checks + bounded lazy expiry sweep at capacity,
 * followed by oldest insertion-order FIFO eviction) and guards {@link #release(String, String)}
 * with constant-time ownership-token comparison so concurrent deliveries cannot evict another
 * thread's active lease.
 */
public final class InMemoryPaymosEventReplayStore implements PaymosEventReplayStore {

    /** Default maximum number of cached event deduplication keys. */
    public static final int DEFAULT_MAX_ENTRIES = 10_000;

    /** Hard ceiling for configurable in-memory entry count. */
    public static final int MAX_ALLOWED_ENTRIES = 1_000_000;

    /** Default entry TTL in seconds (24 hours). */
    public static final long DEFAULT_TTL_SECONDS = 86_400L;

    /** Hard ceiling for entry TTL in seconds (7 days). */
    public static final long MAX_TTL_SECONDS = 604_800L;

    private static final HexFormat LOWER_HEX = HexFormat.of();
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int LAZY_EXPIRY_SCAN_BUDGET = 64;

    private final ReentrantLock lock = new ReentrantLock();
    private final LinkedHashMap<String, LeaseEntry> entries;
    private final int maxEntries;
    private final long defaultTtlSeconds;
    private final LongSupplier clockSeconds;

    private record LeaseEntry(String ownerToken, long expiresAtSeconds) {
        boolean isExpired(long nowSeconds) {
            return nowSeconds >= expiresAtSeconds;
        }
    }

    /**
     * Creates a store with default bounds ({@value #DEFAULT_MAX_ENTRIES} entries,
     * {@value #DEFAULT_TTL_SECONDS}s default TTL, UTC system clock).
     */
    public InMemoryPaymosEventReplayStore() {
        this(DEFAULT_MAX_ENTRIES, DEFAULT_TTL_SECONDS, () -> Instant.now().getEpochSecond());
    }

    /**
     * Creates a store with explicit maximum capacity and default TTL using the UTC system clock.
     *
     * @param maxEntries maximum entries retained in memory ({@code 1..1000000})
     * @param defaultTtlSeconds fallback TTL in seconds when caller passes {@code <= 0} ({@code 1..604800})
     */
    public InMemoryPaymosEventReplayStore(int maxEntries, long defaultTtlSeconds) {
        this(maxEntries, defaultTtlSeconds, () -> Instant.now().getEpochSecond());
    }

    /**
     * Creates a store with explicit maximum capacity, default TTL, and injectable epoch-second clock.
     *
     * @param maxEntries maximum entries retained in memory ({@code 1..1000000})
     * @param defaultTtlSeconds fallback TTL in seconds ({@code 1..604800})
     * @param clockSeconds epoch-second clock supplier
     */
    public InMemoryPaymosEventReplayStore(int maxEntries, long defaultTtlSeconds, LongSupplier clockSeconds) {
        if (maxEntries < 1 || maxEntries > MAX_ALLOWED_ENTRIES) {
            throw new IllegalArgumentException(
                    "maxEntries must be between 1 and " + MAX_ALLOWED_ENTRIES + ".");
        }
        if (defaultTtlSeconds < 1L || defaultTtlSeconds > MAX_TTL_SECONDS) {
            throw new IllegalArgumentException(
                    "defaultTtlSeconds must be between 1 and " + MAX_TTL_SECONDS + ".");
        }
        this.maxEntries = maxEntries;
        this.defaultTtlSeconds = defaultTtlSeconds;
        this.clockSeconds = Objects.requireNonNull(clockSeconds, "clockSeconds");
        this.entries = new LinkedHashMap<>(Math.min(maxEntries, 256), 0.75f, false);
    }

    @Override
    public Optional<String> tryAcquire(String deduplicationKey, long ttlSeconds) {
        String key = validateKey(deduplicationKey);
        long effectiveTtl = ttlSeconds > 0L ? Math.min(ttlSeconds, MAX_TTL_SECONDS) : defaultTtlSeconds;

        lock.lock();
        try {
            long now = clockSeconds.getAsLong();
            LeaseEntry existing = entries.get(key);
            if (existing != null) {
                if (!existing.isExpired(now)) {
                    return Optional.empty();
                }
                entries.remove(key);
            }
            if (entries.size() >= maxEntries) {
                evictExpiredBoundedLocked(now);
            }
            while (entries.size() >= maxEntries) {
                Iterator<Map.Entry<String, LeaseEntry>> it = entries.entrySet().iterator();
                if (!it.hasNext()) {
                    break;
                }
                it.next();
                it.remove();
            }
            long expiresAt = now > Long.MAX_VALUE - effectiveTtl ? Long.MAX_VALUE : now + effectiveTtl;
            String ownerToken = generateOwnerToken();
            entries.put(key, new LeaseEntry(ownerToken, expiresAt));
            return Optional.of(ownerToken);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void release(String deduplicationKey, String ownerToken) {
        if (deduplicationKey == null || deduplicationKey.isBlank() || ownerToken == null || ownerToken.isBlank()) {
            return;
        }
        byte[] expectedBytes = ownerToken.getBytes(StandardCharsets.UTF_8);
        lock.lock();
        try {
            LeaseEntry existing = entries.get(deduplicationKey);
            if (existing != null) {
                byte[] currentBytes = existing.ownerToken().getBytes(StandardCharsets.UTF_8);
                if (MessageDigest.isEqual(currentBytes, expectedBytes)) {
                    entries.remove(deduplicationKey);
                }
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public boolean contains(String deduplicationKey) {
        if (deduplicationKey == null || deduplicationKey.isBlank()) {
            return false;
        }
        lock.lock();
        try {
            long now = clockSeconds.getAsLong();
            LeaseEntry existing = entries.get(deduplicationKey);
            if (existing == null) {
                return false;
            }
            if (existing.isExpired(now)) {
                entries.remove(deduplicationKey);
                return false;
            }
            return true;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns the current number of unexpired entries held by this store.
     *
     * @return current active entry count
     */
    public int size() {
        lock.lock();
        try {
            long now = clockSeconds.getAsLong();
            evictExpiredLocked(now);
            return entries.size();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Removes all entries from this store.
     */
    public void clear() {
        lock.lock();
        try {
            entries.clear();
        } finally {
            lock.unlock();
        }
    }

    private void evictExpiredBoundedLocked(long now) {
        Iterator<Map.Entry<String, LeaseEntry>> it = entries.entrySet().iterator();
        int scanned = 0;
        while (it.hasNext() && scanned < LAZY_EXPIRY_SCAN_BUDGET) {
            scanned++;
            if (it.next().getValue().isExpired(now)) {
                it.remove();
            }
        }
    }

    private void evictExpiredLocked(long now) {
        Iterator<Map.Entry<String, LeaseEntry>> it = entries.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().isExpired(now)) {
                it.remove();
            }
        }
    }

    private static String validateKey(String key) {
        if (key == null || key.isBlank() || key.length() > 256
                || PaymosRedactor.containsControlChar(key)
                || PaymosRedactor.containsUnpairedSurrogate(key)) {
            throw new IllegalArgumentException("deduplicationKey must be a clean non-blank identifier.");
        }
        return key;
    }

    private static String generateOwnerToken() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        return LOWER_HEX.formatHex(bytes);
    }

    @Override
    public String toString() {
        return "InMemoryPaymosEventReplayStore[maxEntries=" + maxEntries
                + ", defaultTtlSeconds=" + defaultTtlSeconds + "]";
    }
}
