/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper.render;

import com.carvetrace.protocol.tamper.proto.TamperReport;
import java.util.Objects;

/**
 * Input to every tamper-report renderer : a signed {@link TamperReport}. Unlike {@code
 * RenderedReport} the attestation is not passed alongside — {@code TamperReport} carries its own
 * {@link com.carvetrace.protocol.report.proto.Attestation} field, so the report alone is
 * sufficient.
 */
public record RenderedTamperReport(TamperReport report) {

    public RenderedTamperReport {
        Objects.requireNonNull(report, "report");
    }
}
