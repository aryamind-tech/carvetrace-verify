/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.verify.report.CanonicalReportSerializer;
import com.google.protobuf.InvalidProtocolBufferException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Common JSON envelope used by every renderer to carry the {@link RenderedReport} payload across
 * formats. The shape is intentionally trivial :
 *
 * <pre>{@code
 * {
 *   "schema":           "carvetrace.attestation-envelope.v1",
 *   "canonical_report": "<base64 of deterministic-proto bytes>",
 *   "attestation":      "<base64 of Attestation proto bytes>"
 * }
 * }</pre>
 *
 * <p>HTML renderers wrap this in a {@code <script
 * type="application/x-carvetrace-attestation+json">} tag ; PDF renderers attach it as an embedded
 * file ; Markdown renderers fence it between documented delimiters ; JSON renderers nest it under a
 * top-level key. The verifier parses the format-specific surface, recovers this envelope, decodes
 * the base64s, and feeds the proto bytes back to {@link AttestationVerifier}.
 */
public final class AttestationEnvelope {

    /** Schema discriminator for the JSON envelope ; verifiers refuse what they don't know. */
    public static final String ENVELOPE_SCHEMA = "carvetrace.attestation-envelope.v1";

    /** MIME-style discriminator for the HTML script tag and the PDF embedded file. */
    public static final String MIME_TYPE = "application/x-carvetrace-attestation+json";

    /** Embedded-file name used inside PDFs. */
    public static final String PDF_ATTACHMENT_NAME = "carvetrace-attestation.json";

    private AttestationEnvelope() {}

    /** Serialize {@link RenderedReport} into the canonical envelope JSON bytes. */
    public static byte[] toJson(RenderedReport rendered) {
        byte[] reportBytes = CanonicalReportSerializer.serialize(rendered.report());
        byte[] attBytes = rendered.attestation().toByteArray();
        Base64.Encoder b64 = Base64.getEncoder().withoutPadding();
        String json =
                "{\n"
                        + "  \"schema\": \""
                        + ENVELOPE_SCHEMA
                        + "\",\n"
                        + "  \"canonical_report\": \""
                        + b64.encodeToString(reportBytes)
                        + "\",\n"
                        + "  \"attestation\": \""
                        + b64.encodeToString(attBytes)
                        + "\"\n"
                        + "}\n";
        return json.getBytes(StandardCharsets.UTF_8);
    }

    /** Parse the canonical envelope JSON back into a {@link RenderedReport}. */
    public static RenderedReport fromJson(byte[] jsonBytes) throws InvalidProtocolBufferException {
        String json = new String(jsonBytes, StandardCharsets.UTF_8);
        String reportB64 = extractStringField(json, "canonical_report");
        String attB64 = extractStringField(json, "attestation");
        Base64.Decoder dec = Base64.getDecoder();
        CanonicalReport report = CanonicalReport.parseFrom(dec.decode(reportB64));
        Attestation att = Attestation.parseFrom(dec.decode(attB64));
        return new RenderedReport(report, att);
    }

    /**
     * Tiny string-field extractor for the envelope JSON. Avoids a Jackson dep on the verifier code
     * path ; the envelope shape is fixed and trivial enough that a substring extractor is
     * sufficient.
     */
    private static String extractStringField(String json, String key) {
        String marker = "\"" + key + "\":";
        int idx = json.indexOf(marker);
        if (idx < 0) {
            throw new IllegalArgumentException("envelope JSON missing field '" + key + "'");
        }
        int q = json.indexOf('"', idx + marker.length());
        if (q < 0) throw new IllegalArgumentException("malformed envelope JSON near '" + key + "'");
        int end = json.indexOf('"', q + 1);
        if (end < 0)
            throw new IllegalArgumentException("unterminated envelope JSON value '" + key + "'");
        return json.substring(q + 1, end);
    }
}
