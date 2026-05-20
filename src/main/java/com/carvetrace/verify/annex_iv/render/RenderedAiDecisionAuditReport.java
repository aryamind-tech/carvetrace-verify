/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import java.util.Objects;

/**
 * Input to every Annex IV supplement renderer : a signed {@link AnnexIvAuditTrailSupplement}. The
 * supplement already carries its own {@link com.carvetrace.protocol.report.proto.Attestation}
 * field, so a single proto is the only input the renderers need.
 */
public record RenderedAiDecisionAuditReport(AnnexIvAuditTrailSupplement supplement) {

    public RenderedAiDecisionAuditReport {
        Objects.requireNonNull(supplement, "supplement");
    }
}
