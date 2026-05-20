/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import com.carvetrace.protocol.report.proto.Attestation;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;

/**
 * v0.3 alias for {@link AiEvidenceCoverageReportSigner}. Static-method delegate.
 *
 * @deprecated since v0.4 ; use {@link AiEvidenceCoverageReportSigner} instead. Will be removed in
 *     v0.5 ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class Article12CoverageReportSigner {

    private Article12CoverageReportSigner() {}

    /**
     * @see AiEvidenceCoverageReportSigner#sign(Article12CoverageReport, PrivateKey, byte[])
     */
    public static Attestation sign(
            Article12CoverageReport report,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        return AiEvidenceCoverageReportSigner.sign(
                report, producerPrivateKey, producerKeyFingerprint);
    }

    /**
     * P3.A — overload accepting the v0.4 generic proto type. Delegates to the new signer.
     *
     * @see AiEvidenceCoverageReportSigner#sign(AiEvidenceCoverageReport, PrivateKey, byte[])
     */
    public static Attestation sign(
            AiEvidenceCoverageReport report,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        return AiEvidenceCoverageReportSigner.sign(
                report, producerPrivateKey, producerKeyFingerprint);
    }
}
