/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

/**
 * v0.3 alias for {@link RenderedAiDecisionAuditReportParser}. Static-method delegate.
 *
 * <p><b>Nested-type compatibility note</b> : the {@link RenderedAiDecisionAuditReportParser.Format}
 * enum lives on the new class. A v0.3 caller binding the result with the OLD nested-type reference
 * must update to {@link RenderedAiDecisionAuditReportParser.Format}.
 *
 * @deprecated since v0.4 ; use {@link RenderedAiDecisionAuditReportParser} instead. Will be removed
 *     in v0.5 ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class RenderedAnnexIvSupplementParser {

    private RenderedAnnexIvSupplementParser() {}

    /**
     * @see RenderedAiDecisionAuditReportParser#detectFormat
     */
    public static RenderedAiDecisionAuditReportParser.Format detectFormat(byte[] bytes) {
        return RenderedAiDecisionAuditReportParser.detectFormat(bytes);
    }

    /**
     * @see RenderedAiDecisionAuditReportParser#parse
     */
    public static RenderedAiDecisionAuditReport parse(byte[] bytes) {
        return RenderedAiDecisionAuditReportParser.parse(bytes);
    }
}
