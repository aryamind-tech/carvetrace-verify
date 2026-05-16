/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import java.util.Objects;

/**
 * Input to every report renderer : the canonical proto report + the producer's signed {@link
 * Attestation} over it. The two halves travel together through every format ; the renderer embeds
 * both per the format's pattern, and the offline verifier extracts both back via {@link
 * RenderedReportParser}.
 */
public record RenderedReport(CanonicalReport report, Attestation attestation) {

    public RenderedReport {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(attestation, "attestation");
    }
}
