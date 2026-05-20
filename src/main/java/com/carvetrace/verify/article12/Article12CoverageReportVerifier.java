/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import java.security.PublicKey;

/**
 * v0.3 alias for {@link AiEvidenceCoverageReportVerifier}. Static-method + static-constant
 * delegate.
 *
 * <p><b>Nested-type compatibility note</b> : the {@link AiEvidenceCoverageReportVerifier.Reason}
 * enum and {@link AiEvidenceCoverageReportVerifier.Result} record live on the new class. A v0.3
 * caller binding a result with the OLD nested-type reference (e.g. {@code
 * Article12CoverageReportVerifier.Result r = verify(...)}) must update to {@link
 * AiEvidenceCoverageReportVerifier.Result} OR use {@code var r = verify(...)}. This shim returns
 * the NEW nested types ; Java type aliases are not available to bridge the gap.
 *
 * @deprecated since v0.4 ; use {@link AiEvidenceCoverageReportVerifier} instead. Will be removed in
 *     v0.5 ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class Article12CoverageReportVerifier {

    private Article12CoverageReportVerifier() {}

    /**
     * @see AiEvidenceCoverageReportVerifier#SCHEMA_VERSION_LEGACY_V03
     */
    public static final String SCHEMA_VERSION_LEGACY_V03 =
            AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_LEGACY_V03;

    /**
     * @see AiEvidenceCoverageReportVerifier#SCHEMA_VERSION_V04
     */
    public static final String SCHEMA_VERSION_V04 =
            AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_V04;

    /**
     * @see AiEvidenceCoverageReportVerifier#SCHEMA_VERSION
     */
    public static final String SCHEMA_VERSION = AiEvidenceCoverageReportVerifier.SCHEMA_VERSION;

    /**
     * @see AiEvidenceCoverageReportVerifier#verify(Article12CoverageReport, PublicKey)
     */
    public static AiEvidenceCoverageReportVerifier.Result verify(
            Article12CoverageReport report, PublicKey verifyingKey) {
        return AiEvidenceCoverageReportVerifier.verify(report, verifyingKey);
    }

    /**
     * P3.B — overload accepting the v0.4 generic proto type. Delegates to the new verifier.
     *
     * @see
     *     AiEvidenceCoverageReportVerifier#verify(com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport,
     *     PublicKey)
     */
    public static AiEvidenceCoverageReportVerifier.Result verify(
            com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport report,
            PublicKey verifyingKey) {
        return AiEvidenceCoverageReportVerifier.verify(report, verifyingKey);
    }
}
