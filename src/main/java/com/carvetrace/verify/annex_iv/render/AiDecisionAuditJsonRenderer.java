/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.google.protobuf.util.JsonFormat;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * JSON renderer for a {@link RenderedAiDecisionAuditReport}. Mirrors {@code JsonReportRenderer} and
 * {@code TamperReportJsonRenderer} : a pretty proto-to-JSON projection of the supplement under the
 * top-level {@code "supplement"} key, plus the raw supplement wire bytes under {@code
 * "_annex_iv_attestation_envelope_b64"} so the verifier can recompute hashes from the exact same
 * bytes the producer signed.
 *
 * <p>Reproducibility : same {@link RenderedAiDecisionAuditReport} → byte-identical output.
 */
public final class AiDecisionAuditJsonRenderer {

    public static final String ATTESTATION_KEY = "_annex_iv_attestation_envelope_b64";

    private AiDecisionAuditJsonRenderer() {}

    public static byte[] render(RenderedAiDecisionAuditReport rendered) {
        try {
            AiDecisionAuditReport s = rendered.supplement();
            String supplementJson =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(s);
            String b64 = Base64.getEncoder().withoutPadding().encodeToString(s.toByteArray());
            StringBuilder sb = new StringBuilder(supplementJson.length() + 256);
            sb.append("{\"supplement\":").append(supplementJson);
            sb.append(",\"").append(ATTESTATION_KEY).append("\":\"").append(b64).append("\"}");
            return sb.toString().getBytes(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "AI decision audit-trail supplement JSON rendering failed: " + e.getMessage(),
                    e);
        }
    }
}
