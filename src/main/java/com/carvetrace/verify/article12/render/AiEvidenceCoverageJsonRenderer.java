/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.google.protobuf.util.JsonFormat;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * JSON renderer for the coverage shape. Mirrors {@code AiDecisionAuditJsonRenderer} : a pretty
 * proto-to-JSON projection of the report under the top-level {@code "report"} key, plus the raw
 * report wire bytes under {@code "_ai_evidence_coverage_attestation_envelope_b64"} so the verifier
 * can recompute hashes from the exact same bytes the producer signed.
 *
 * <p>Reproducibility : same {@link RenderedAiEvidenceCoverageReport} → byte-identical output.
 */
public final class AiEvidenceCoverageJsonRenderer {

    public static final String ATTESTATION_KEY = "_ai_evidence_coverage_attestation_envelope_b64";

    private AiEvidenceCoverageJsonRenderer() {}

    public static byte[] render(RenderedAiEvidenceCoverageReport rendered) {
        try {
            AiEvidenceCoverageReport r = rendered.report();
            String reportJson =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(r);
            String b64 = Base64.getEncoder().withoutPadding().encodeToString(r.toByteArray());
            StringBuilder sb = new StringBuilder(reportJson.length() + 256);
            sb.append("{\"report\":").append(reportJson);
            sb.append(",\"").append(ATTESTATION_KEY).append("\":\"").append(b64).append("\"}");
            return sb.toString().getBytes(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "AI Evidence Coverage JSON rendering failed: " + e.getMessage(), e);
        }
    }
}
