/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.Article12CoverageReport;

/**
 * v0.3 alias for {@link AiEvidenceCoverageReportSerializer}. Static-method delegate — every public
 * static API of the renamed class is re-exported here so v0.3 callers {@code
 * Article12CoverageReportSerializer.serializeForSigning(...)} continue to compile.
 *
 * @deprecated since v0.4 ; use {@link AiEvidenceCoverageReportSerializer} instead. Will be removed
 *     in v0.5 ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class Article12CoverageReportSerializer {

    private Article12CoverageReportSerializer() {}

    /**
     * @see AiEvidenceCoverageReportSerializer#serializeForSigning(Article12CoverageReport)
     */
    public static byte[] serializeForSigning(Article12CoverageReport r) {
        return AiEvidenceCoverageReportSerializer.serializeForSigning(r);
    }

    /**
     * @see AiEvidenceCoverageReportSerializer#canonicalHash(Article12CoverageReport)
     */
    public static byte[] canonicalHash(Article12CoverageReport r) {
        return AiEvidenceCoverageReportSerializer.canonicalHash(r);
    }
}
