package io.paymos.shiro;

import java.util.Optional;

/**
 * Pluggable idempotency and replay-protection store for verified Paymos webhook deliveries,
 * keyed by environment-isolated {@code <live|test>:<event_id>}.
 *
 * <p>Implementations may back deduplication with in-memory bounded storage
 * ({@link InMemoryPaymosEventReplayStore}), Redis, JDBC, or a distributed cache. Ownership-token
 * leases allow {@link PaymosWebhookAuthenticatingFilter} to roll back an in-flight claim if a
 * downstream controller throws an exception or responds with HTTP {@code 5xx}, ensuring genuine
 * Paymos retries are never falsely suppressed.
 */
public interface PaymosEventReplayStore {

    /**
     * Atomically claims {@code deduplicationKey} for {@code ttlSeconds} if it is not currently
     * active in the store.
     *
     * @param deduplicationKey environment-isolated key ({@code <live|test>:<event_id>})
     * @param ttlSeconds positive entry time-to-live in seconds
     * @return non-empty unique ownership token if the key was newly claimed, or
     *         {@link Optional#empty()} if the event was already processed or is currently in flight
     */
    Optional<String> tryAcquire(String deduplicationKey, long ttlSeconds);

    /**
     * Releases a previously claimed lease only when {@code ownerToken} matches the active lease
     * holder. Calls with a mismatched, null, or already-expired token MUST be ignored.
     *
     * @param deduplicationKey environment-isolated key ({@code <live|test>:<event_id>})
     * @param ownerToken unique ownership token returned by {@link #tryAcquire(String, long)}
     */
    void release(String deduplicationKey, String ownerToken);

    /**
     * Returns {@code true} if {@code deduplicationKey} is currently present and unexpired.
     *
     * @param deduplicationKey environment-isolated key ({@code <live|test>:<event_id>})
     * @return {@code true} if currently tracked
     */
    default boolean contains(String deduplicationKey) {
        return false;
    }
}
