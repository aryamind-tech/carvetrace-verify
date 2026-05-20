/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;

/**
 * v0.3 alias for {@link AiDecisionAuditSerializer}. Static-method delegate.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditSerializer} instead. Will be removed in v0.5
 *     ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class AnnexIvSupplementSerializer {

    private AnnexIvSupplementSerializer() {}

    /**
     * @see AiDecisionAuditSerializer#serializeForSigning(AnnexIvAuditTrailSupplement)
     */
    public static byte[] serializeForSigning(AnnexIvAuditTrailSupplement s) {
        return AiDecisionAuditSerializer.serializeForSigning(s);
    }

    /**
     * @see AiDecisionAuditSerializer#canonicalHash(AnnexIvAuditTrailSupplement)
     */
    public static byte[] canonicalHash(AnnexIvAuditTrailSupplement s) {
        return AiDecisionAuditSerializer.canonicalHash(s);
    }
}
