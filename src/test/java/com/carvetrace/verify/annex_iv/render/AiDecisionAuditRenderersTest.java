/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.BiasMonitoringSummary;
import com.carvetrace.protocol.annex_iv.proto.DatasetReferenceSummary;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.annex_iv.proto.ModelRegistrationSummary;
import com.carvetrace.protocol.annex_iv.proto.TamperingObservation;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.annex_iv.AiDecisionAuditBuilder;
import com.carvetrace.verify.annex_iv.AiDecisionAuditSigner;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Pins the contract for the 4 Annex IV supplement renderers : (a) PDF reproducibility, (b) HTML +
 * Markdown carry the documented section headings, (c) each format roundtrips through {@link
 * RenderedAiDecisionAuditReportParser} and recovers the original signed supplement, (d) the parser
 * rejects garbage input.
 */
class AiDecisionAuditRenderersTest {

    private static KeyPair kp;
    private static byte[] fingerprint;
    private static RenderedAiDecisionAuditReport sample;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = MessageDigest.getInstance("SHA-256").digest(kp.getPublic().getEncoded());

        byte[] hash32 = new byte[32];
        for (int i = 0; i < 32; i++) hash32[i] = (byte) i;

        TsaAnchor anchor =
                TsaAnchor.newBuilder()
                        .setAnchorTimeHlc(1715817600000L)
                        .setTsaProvider("DigiCert")
                        .setChainHeadAtAnchor(ByteString.copyFrom(hash32))
                        .build();

        ModelRegistrationSummary model =
                ModelRegistrationSummary.newBuilder()
                        .setRegistrationEventHash(ByteString.copyFrom(hash32))
                        .setModelId("credit-scoring-v3")
                        .setModelVersion("3.4.1")
                        .setModelVersionHash(ByteString.copyFrom(hash32))
                        .setApplicableToDomain("essential_services")
                        .setRegistrationStatus("ACTIVE")
                        .setEffectiveFromHlc(1711843200000L)
                        .setEffectiveUntilHlc(1714521600000L)
                        .build();

        DatasetReferenceSummary dataset =
                DatasetReferenceSummary.newBuilder()
                        .setReferenceEventHash(ByteString.copyFrom(hash32))
                        .setDatasetId("training-2024-q1")
                        .setDatasetVersion("v1")
                        .setDatasetHash(ByteString.copyFrom(hash32))
                        .setDatasetRole("training")
                        .setContainsPersonalData(true)
                        .build();

        BiasMonitoringSummary bias =
                BiasMonitoringSummary.newBuilder()
                        .setMonitoringEventHash(ByteString.copyFrom(hash32))
                        .setModelId("credit-scoring-v3")
                        .setMonitoringPeriodFromHlc(1711843200000L)
                        .setMonitoringPeriodToHlc(1714521600000L)
                        .setMetricsCount(5)
                        .setWithinThresholdCount(5)
                        .setActionTaken("none")
                        .build();

        TamperingObservation tamper =
                TamperingObservation.newBuilder()
                        .setDetectedAtHlc(1714521600000L)
                        .setDetectionType("chain_link_broken")
                        .setFirstDivergenceSeq(42L)
                        .setResolved(true)
                        .setResolutionEventHash(ByteString.copyFrom(hash32))
                        .build();

        HumanOversightStatistics oversight =
                HumanOversightStatistics.newBuilder()
                        .setTotalInferencesInPeriod(10_000L)
                        .setInferencesWithOversight(1_234L)
                        .setOversightActionsApprove(1_000L)
                        .setOversightActionsOverride(150L)
                        .setOversightActionsReject(84L)
                        .setOversightRatioPercent(12.34)
                        .addDistinctReviewerFingerprints("aabbccdd")
                        .addDistinctReviewerFingerprints("eeff0011")
                        .build();

        AuditTrailIntegrity audit =
                AuditTrailIntegrity.newBuilder()
                        .setRangeMerkleRoot(ByteString.copyFrom(hash32))
                        .setRangeFirstSeq(0L)
                        .setRangeLastSeq(9_999L)
                        .setPreRangeChainHead(ByteString.copyFrom(hash32))
                        .setPostRangeChainHead(ByteString.copyFrom(hash32))
                        .setChainRootAtGeneration(ByteString.copyFrom(hash32))
                        .setTotalEventsInPeriod(10_000L)
                        .setIntegrityVerdict("VERIFIED")
                        .build();

        InferenceStatistics inference =
                InferenceStatistics.newBuilder()
                        .setTotalInferences(10_000L)
                        .putInferencesByModel("credit-scoring-v3", 10_000L)
                        .putDecisionsByOutcome("approve", 7_000L)
                        .putDecisionsByOutcome("reject", 3_000L)
                        .setAvgConfidenceScore(0.8723)
                        .setLowConfidenceCount(47)
                        .build();

        AnnexIvAuditTrailSupplement unsigned =
                new AiDecisionAuditBuilder()
                        .supplementId("supp-2024-q1")
                        .generatedAt(1715817600000L, "2026-05-16T00:00:00Z")
                        .period(
                                1711843200000L,
                                1714521600000L,
                                "2026-03-30T00:00:00Z",
                                "2026-05-01T00:00:00Z")
                        .producerContext(
                                "acme-payments",
                                "Acme Payments",
                                "acme-finance-eu",
                                7,
                                fingerprint,
                                "postgres-prod")
                        .modelsInPeriod(List.of(model))
                        .datasetsInPeriod(List.of(dataset))
                        .biasObservations(List.of(bias))
                        .tamperingObservations(List.of(tamper))
                        .oversightStats(oversight)
                        .auditTrail(audit)
                        .inferenceStats(inference)
                        .tsaAnchors(List.of(anchor))
                        .build();

        Attestation att = AiDecisionAuditSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        AnnexIvAuditTrailSupplement signed = unsigned.toBuilder().setAttestation(att).build();
        sample = new RenderedAiDecisionAuditReport(signed);
    }

    // ---- PDF reproducibility ----

    @Test
    void pdf_render_is_byte_reproducible() {
        byte[] a = AiDecisionAuditPdfRenderer.render(sample);
        byte[] b = AiDecisionAuditPdfRenderer.render(sample);
        assertArrayEquals(a, b, "Annex IV PDF MUST be byte-identical for identical inputs");
        assertEquals('%', (char) a[0]);
        assertEquals('P', (char) a[1]);
    }

    // ---- Section presence ----

    @Test
    void html_render_contains_expected_section_headings() {
        byte[] html = AiDecisionAuditHtmlRenderer.render(sample);
        String s = new String(html, StandardCharsets.UTF_8);
        assertTrue(s.contains("AI Act Annex IV Audit Trail Supplement"), "title missing");
        assertTrue(s.contains("Section 1"), "Section 1 heading missing");
        assertTrue(s.contains("Section 2"), "Section 2 heading missing");
        assertTrue(s.contains("Section 3"), "Section 3 heading missing");
        assertTrue(s.contains("Section 4"), "Section 4 heading missing");
        assertTrue(s.contains("Section 5"), "Section 5 heading missing");
        assertTrue(s.contains("Section 6"), "Section 6 heading missing");
        assertTrue(s.contains("VERIFIED"), "integrity verdict missing");
        assertTrue(
                s.contains(AiDecisionAuditHtmlRenderer.MIME_TYPE),
                "embedded attestation MIME type missing");
    }

    @Test
    void markdown_render_contains_expected_section_headings() {
        byte[] md = AiDecisionAuditMarkdownRenderer.render(sample);
        String s = new String(md, StandardCharsets.UTF_8);
        assertTrue(s.contains("# AI Act Annex IV Audit Trail Supplement"), "title missing");
        assertTrue(s.contains("## Section 1"), "Section 1 missing");
        assertTrue(s.contains("## Section 2"), "Section 2 missing");
        assertTrue(s.contains("## Section 3"), "Section 3 missing");
        assertTrue(s.contains("## Section 4"), "Section 4 missing");
        assertTrue(s.contains("## Section 5"), "Section 5 missing");
        assertTrue(s.contains("## Section 6"), "Section 6 missing");
        assertTrue(
                s.contains(AiDecisionAuditMarkdownRenderer.ATTESTATION_BEGIN),
                "attestation begin delimiter missing");
        assertTrue(
                s.contains(AiDecisionAuditMarkdownRenderer.ATTESTATION_END),
                "attestation end delimiter missing");
    }

    // ---- Roundtrips via parser ----

    @Test
    void json_render_roundtrips_via_parser() {
        byte[] json = AiDecisionAuditJsonRenderer.render(sample);
        assertEquals(
                RenderedAiDecisionAuditReportParser.Format.JSON,
                RenderedAiDecisionAuditReportParser.detectFormat(json));
        RenderedAiDecisionAuditReport recovered = RenderedAiDecisionAuditReportParser.parse(json);
        assertEquals(sample.supplement(), recovered.supplement());
    }

    @Test
    void html_render_roundtrips_via_parser() {
        byte[] html = AiDecisionAuditHtmlRenderer.render(sample);
        assertEquals(
                RenderedAiDecisionAuditReportParser.Format.HTML,
                RenderedAiDecisionAuditReportParser.detectFormat(html));
        RenderedAiDecisionAuditReport recovered = RenderedAiDecisionAuditReportParser.parse(html);
        assertEquals(sample.supplement(), recovered.supplement());
    }

    @Test
    void pdf_render_roundtrips_via_parser() {
        byte[] pdf = AiDecisionAuditPdfRenderer.render(sample);
        assertEquals(
                RenderedAiDecisionAuditReportParser.Format.PDF,
                RenderedAiDecisionAuditReportParser.detectFormat(pdf));
        RenderedAiDecisionAuditReport recovered = RenderedAiDecisionAuditReportParser.parse(pdf);
        assertEquals(sample.supplement(), recovered.supplement());
    }

    @Test
    void markdown_render_roundtrips_via_parser() {
        byte[] md = AiDecisionAuditMarkdownRenderer.render(sample);
        assertEquals(
                RenderedAiDecisionAuditReportParser.Format.MARKDOWN,
                RenderedAiDecisionAuditReportParser.detectFormat(md));
        RenderedAiDecisionAuditReport recovered = RenderedAiDecisionAuditReportParser.parse(md);
        assertEquals(sample.supplement(), recovered.supplement());
    }

    @Test
    void parser_rejects_random_bytes() {
        byte[] junk = new byte[] {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        assertThrows(
                AiDecisionAuditParseException.class,
                () -> RenderedAiDecisionAuditReportParser.parse(junk));
    }
}
