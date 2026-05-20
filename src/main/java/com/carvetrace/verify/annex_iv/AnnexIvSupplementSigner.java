/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.report.proto.Attestation;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;

/**
 * v0.3 alias for {@link AiDecisionAuditSigner}. Static-method delegate.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditSigner} instead. Will be removed in v0.5
 *     ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class AnnexIvSupplementSigner {

    private AnnexIvSupplementSigner() {}

    /**
     * @see AiDecisionAuditSigner#sign(AnnexIvAuditTrailSupplement, PrivateKey, byte[])
     */
    public static Attestation sign(
            AnnexIvAuditTrailSupplement supplement,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        return AiDecisionAuditSigner.sign(supplement, producerPrivateKey, producerKeyFingerprint);
    }

    /**
     * P3.A — overload accepting the v0.4 generic proto type.
     *
     * @see AiDecisionAuditSigner#sign(AiDecisionAuditReport, PrivateKey, byte[])
     */
    public static Attestation sign(
            AiDecisionAuditReport report,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        return AiDecisionAuditSigner.sign(report, producerPrivateKey, producerKeyFingerprint);
    }
}
