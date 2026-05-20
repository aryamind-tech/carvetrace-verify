/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.rich;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.verify.annex_iv.AiDecisionAuditBuilder;
import com.carvetrace.verify.annex_iv.render.AiDecisionAuditXmlRenderer;
import com.carvetrace.verify.annex_iv.render.RenderedAiDecisionAuditReport;
import com.carvetrace.verify.article12.AiEvidenceCoverageBuilder;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageXmlRenderer;
import com.carvetrace.verify.article12.render.RenderedAiEvidenceCoverageReport;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 4b — pins the XML renderer contract for BOTH report shapes.
 *
 * <p>The renderers ship the simple signed-XML variant (Q2 decision) : the {@code
 * <attestation-envelope-b64>} block carries the producer-signed proto bytes verbatim. Full
 * XAdES-BES profile is deferred to v0.5. The verifier extracts the b64, parses the proto, and
 * validates via the standard verifier path — same crypto invariants as HTML / PDF / Markdown /
 * JSON.
 */
class XmlRenderersTest {

    @Test
    void audit_xml_renderer_produces_well_formed_xml_with_namespace_and_root() {
        AiDecisionAuditReport r = baseAudit();
        byte[] xml = AiDecisionAuditXmlRenderer.render(new RenderedAiDecisionAuditReport(r));
        String s = new String(xml, StandardCharsets.UTF_8);
        assertTrue(s.startsWith("<?xml version=\"1.0\""), "must start with XML declaration");
        assertTrue(s.contains(AiDecisionAuditXmlRenderer.NAMESPACE), "namespace must be present");
        assertTrue(s.contains("<" + AiDecisionAuditXmlRenderer.ROOT_ELEMENT), "root element");
        assertTrue(s.contains("<report-json>"), "report-json block");
        assertTrue(s.contains("<attestation-envelope-b64>"), "attestation b64 block");
    }

    @Test
    void coverage_xml_renderer_produces_well_formed_xml_with_namespace_and_root() {
        AiEvidenceCoverageReport r = baseCoverage();
        byte[] xml = AiEvidenceCoverageXmlRenderer.render(new RenderedAiEvidenceCoverageReport(r));
        String s = new String(xml, StandardCharsets.UTF_8);
        assertTrue(s.startsWith("<?xml version=\"1.0\""));
        assertTrue(s.contains(AiEvidenceCoverageXmlRenderer.NAMESPACE));
        assertTrue(s.contains("<" + AiEvidenceCoverageXmlRenderer.ROOT_ELEMENT));
        assertTrue(s.contains("<report-json>"));
        assertTrue(s.contains("<attestation-envelope-b64>"));
    }

    @Test
    void audit_xml_attestation_envelope_decodes_to_original_proto_bytes() throws Exception {
        AiDecisionAuditReport r = baseAudit();
        byte[] xml = AiDecisionAuditXmlRenderer.render(new RenderedAiDecisionAuditReport(r));
        String s = new String(xml, StandardCharsets.UTF_8);
        String b64 = extractB64(s);
        byte[] decoded = Base64.getDecoder().decode(b64);
        AiDecisionAuditReport recovered = AiDecisionAuditReport.parseFrom(decoded);
        assertEquals(
                r,
                recovered,
                "the envelope b64 MUST decode to bytes that parse identically to the source proto");
    }

    @Test
    void coverage_xml_attestation_envelope_decodes_to_original_proto_bytes() throws Exception {
        AiEvidenceCoverageReport r = baseCoverage();
        byte[] xml = AiEvidenceCoverageXmlRenderer.render(new RenderedAiEvidenceCoverageReport(r));
        String s = new String(xml, StandardCharsets.UTF_8);
        String b64 = extractB64(s);
        byte[] decoded = Base64.getDecoder().decode(b64);
        AiEvidenceCoverageReport recovered = AiEvidenceCoverageReport.parseFrom(decoded);
        assertEquals(r, recovered);
    }

    @Test
    void audit_xml_render_is_byte_reproducible() {
        AiDecisionAuditReport r = baseAudit();
        byte[] a = AiDecisionAuditXmlRenderer.render(new RenderedAiDecisionAuditReport(r));
        byte[] b = AiDecisionAuditXmlRenderer.render(new RenderedAiDecisionAuditReport(r));
        assertArrayEquals(a, b, "audit XML MUST be byte-identical for identical inputs");
    }

    @Test
    void coverage_xml_render_is_byte_reproducible() {
        AiEvidenceCoverageReport r = baseCoverage();
        byte[] a = AiEvidenceCoverageXmlRenderer.render(new RenderedAiEvidenceCoverageReport(r));
        byte[] b = AiEvidenceCoverageXmlRenderer.render(new RenderedAiEvidenceCoverageReport(r));
        assertArrayEquals(a, b);
    }

    // Helpers

    private static String extractB64(String xml) {
        int start = xml.indexOf("<attestation-envelope-b64>");
        int end = xml.indexOf("</attestation-envelope-b64>");
        return xml.substring(start + "<attestation-envelope-b64>".length(), end).trim();
    }

    private static AiDecisionAuditReport baseAudit() {
        return new AiDecisionAuditBuilder()
                .supplementId("xml-test")
                .generatedAt(1_700_000_000_000L, "2026-05-20T00:00:00Z")
                .period(
                        1_700_000_000_000L,
                        1_710_000_000_000L,
                        "2026-05-15T00:00:00Z",
                        "2026-05-20T00:00:00Z")
                .producerContext(
                        "acme-payments",
                        "Acme",
                        "acme-org",
                        7,
                        fill32((byte) 0x42),
                        "postgres-prod")
                .oversightStats(HumanOversightStatistics.getDefaultInstance())
                .auditTrail(
                        AuditTrailIntegrity.newBuilder()
                                .setRangeMerkleRoot(ByteString.copyFrom(fill32((byte) 0x10)))
                                .setIntegrityVerdict("VERIFIED")
                                .build())
                .inferenceStats(InferenceStatistics.getDefaultInstance())
                .build();
    }

    private static AiEvidenceCoverageReport baseCoverage() {
        return new AiEvidenceCoverageBuilder()
                .producerId("acme-payments")
                .producerKeyFingerprint(fill32((byte) 0x42))
                .period(1_700_000_000L, 1_710_000_000L)
                .generatedAtHlc(1_711_000_000L)
                .build();
    }

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }
}
