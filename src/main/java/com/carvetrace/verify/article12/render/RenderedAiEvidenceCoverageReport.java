/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import java.util.Objects;

/**
 * Input to every coverage-shape renderer : a signed {@link AiEvidenceCoverageReport}. Mirrors
 * {@code RenderedAiDecisionAuditReport} ; the report already carries its own {@link
 * com.carvetrace.protocol.report.proto.Attestation} field so a single proto is the only input the
 * renderers need.
 */
public record RenderedAiEvidenceCoverageReport(AiEvidenceCoverageReport report) {

    public RenderedAiEvidenceCoverageReport {
        Objects.requireNonNull(report, "report");
    }
}
