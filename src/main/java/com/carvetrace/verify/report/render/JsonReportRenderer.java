/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import com.google.protobuf.util.JsonFormat;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * JSON renderer for a {@link RenderedReport}. Wraps a human-readable proto-to-JSON projection of
 * the {@link com.carvetrace.protocol.report.proto.CanonicalReport} alongside the raw attestation
 * envelope (under {@code "_attestation_envelope"}) so the verifier has both human- legible content
 * + canonical bytes to recompute hashes from.
 *
 * <p>Reproducibility : same {@link RenderedReport} → byte-identical output. Achieved by using
 * {@link JsonFormat.Printer#omittingInsignificantWhitespace()} (no pretty-print to avoid formatting
 * drift) and a stable field-name ordering driven by the proto3 deterministic encoding the envelope
 * already pins.
 */
public final class JsonReportRenderer {

    private JsonReportRenderer() {}

    public static byte[] render(RenderedReport rendered) {
        try {
            String reportJson =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(rendered.report());
            String attJson =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(rendered.attestation());
            String envelopeB64 =
                    Base64.getEncoder()
                            .withoutPadding()
                            .encodeToString(AttestationEnvelope.toJson(rendered));
            String full =
                    "{\"canonical_report\":"
                            + reportJson
                            + ",\"attestation\":"
                            + attJson
                            + ",\"_attestation_envelope_b64\":\""
                            + envelopeB64
                            + "\"}";
            return full.getBytes(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("JSON rendering failed: " + e.getMessage(), e);
        }
    }
}
