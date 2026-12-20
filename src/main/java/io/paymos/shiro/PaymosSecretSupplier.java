package io.paymos.shiro;

import java.io.Serializable;

/**
 * Serializable supplier of a Paymos webhook signing secret ({@code whsec_*}) or Merchant API
 * credential for Apache Shiro realms and signers.
 *
 * <p>Implementations may load signing secrets dynamically from a secret manager, vault, or runtime
 * environment. Implementations MUST NOT include raw secret characters in {@link Object#toString()}.
 */
@FunctionalInterface
public interface PaymosSecretSupplier extends Serializable {

    /**
     * Resolves the current Paymos signing secret.
     *
     * @return signing secret string, or {@code null} when unconfigured
     */
    String get();
}
