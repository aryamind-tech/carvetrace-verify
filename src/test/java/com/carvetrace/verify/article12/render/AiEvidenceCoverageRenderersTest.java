/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Actor;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.Decision;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.protocol.report.proto.OperationalSummary;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.Subject;
import com.carvetrace.protocol.report.proto.TsaCoverage;
import com.carvetrace.verify.article12.AiEvidenceCoverageBuilder;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSigner;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 4b — pins the contract for the 4 coverage-shape renderers : (a)
 * PDF reproducibility, (b) HTML + Markdown carry the expected section headings, (c) each format
 * round-trips through {@link RenderedAiEvidenceCoverageReportParser}, (d) the parser rejects
 * garbage input, (e) Phase 4a rich behaviours (privacy badge, risk callout above Operational
 * Summary, Independent Verification block) all surface for the coverage shape too.
 */
class AiEvidenceCoverageRenderersTest {

    private static KeyPair kp;
    private static byte[] fingerprint;
    private static RenderedAiEvidenceCoverageReport sample;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = MessageDigest.getInstance("SHA-256").digest(kp.getPublic().getEncoded());
        sample = new RenderedAiEvidenceCoverageReport(signedRichReport());
    }

    @Test
    void pdf_render_is_byte_reproducible() {
        byte[] a = AiEvidenceCoveragePdfRenderer.render(sample);
        byte[] b = AiEvidenceCoveragePdfRenderer.render(sample);
        assertArrayEquals(a, b, "coverage PDF MUST be byte-identical for identical inputs");
        assertEquals('%', (char) a[0]);
        assertEquals('P', (char) a[1]);
    }

    @Test
    void html_render_contains_expected_8_section_headings() {
        String html = htmlString(sample);
        assertTrue(html.contains("AI Evidence Coverage Report"), "v0.4 title");
        assertTrue(html.contains("Cryptographic Integrity Verification"), "section 2");
        assertTrue(html.contains("Operational Summary"), "section 4");
        assertTrue(html.contains("Article 12 subsection verdicts"), "verdicts table");
        assertTrue(html.contains("Independent Verification"), "section 7");
        assertTrue(html.contains(AiEvidenceCoverageHtmlRenderer.MIME_TYPE), "embedded MIME");
    }

    @Test
    void markdown_render_contains_expected_8_section_headings() {
        String md = mdString(sample);
        assertTrue(md.contains("# AI Evidence Coverage Report"), "title");
        assertTrue(md.contains("## Cryptographic Integrity Verification"));
        assertTrue(md.contains("## Operational Summary"));
        assertTrue(md.contains("## Independent Verification"));
        assertTrue(md.contains(AiEvidenceCoverageMarkdownRenderer.ATTESTATION_BEGIN));
        assertTrue(md.contains(AiEvidenceCoverageMarkdownRenderer.ATTESTATION_END));
    }

    @Test
    void html_render_roundtrips_via_parser() {
        byte[] html = AiEvidenceCoverageHtmlRenderer.render(sample);
        assertEquals(
                RenderedAiEvidenceCoverageReportParser.Format.HTML,
                RenderedAiEvidenceCoverageReportParser.detectFormat(html));
        RenderedAiEvidenceCoverageReport recovered =
                RenderedAiEvidenceCoverageReportParser.parse(html);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void pdf_render_roundtrips_via_parser() {
        byte[] pdf = AiEvidenceCoveragePdfRenderer.render(sample);
        assertEquals(
                RenderedAiEvidenceCoverageReportParser.Format.PDF,
                RenderedAiEvidenceCoverageReportParser.detectFormat(pdf));
        RenderedAiEvidenceCoverageReport recovered =
                RenderedAiEvidenceCoverageReportParser.parse(pdf);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void markdown_render_roundtrips_via_parser() {
        byte[] md = AiEvidenceCoverageMarkdownRenderer.render(sample);
        assertEquals(
                RenderedAiEvidenceCoverageReportParser.Format.MARKDOWN,
                RenderedAiEvidenceCoverageReportParser.detectFormat(md));
        RenderedAiEvidenceCoverageReport recovered =
                RenderedAiEvidenceCoverageReportParser.parse(md);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void json_render_roundtrips_via_parser() {
        byte[] json = AiEvidenceCoverageJsonRenderer.render(sample);
        assertEquals(
                RenderedAiEvidenceCoverageReportParser.Format.JSON,
                RenderedAiEvidenceCoverageReportParser.detectFormat(json));
        RenderedAiEvidenceCoverageReport recovered =
                RenderedAiEvidenceCoverageReportParser.parse(json);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void parser_rejects_random_bytes() {
        byte[] junk = new byte[] {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        assertThrows(
                AiEvidenceCoverageParseException.class,
                () -> RenderedAiEvidenceCoverageReportParser.parse(junk));
    }

    @Test
    void privacy_mode_badge_renders_in_html_and_markdown() {
        String html = htmlString(sample);
        assertTrue(html.contains("<span class=\"privacy-badge"), "badge element");
        assertTrue(html.contains("auditor"), "auditor mode text");
        String md = mdString(sample);
        assertTrue(md.contains("[AUDITOR]"), "md mode in title");
    }

    @Test
    void risk_callout_appears_above_operational_summary() {
        String html = htmlString(sample);
        int callout = html.indexOf("<div class=\"risk-callout");
        int summary = html.indexOf("Operational Summary");
        assertTrue(callout > 0, "callout div");
        assertTrue(summary > 0, "operational summary heading");
        assertTrue(
                callout < summary,
                "risk callout MUST appear ABOVE Operational Summary (anti-pattern guard)");
    }

    @Test
    void risk_callout_absent_when_no_indicators() {
        AiEvidenceCoverageReport bare = bareReport().build();
        String html =
                new String(
                        AiEvidenceCoverageHtmlRenderer.render(
                                new RenderedAiEvidenceCoverageReport(bare)),
                        StandardCharsets.UTF_8);
        assertFalse(
                html.contains("<div class=\"risk-callout"),
                "no callout <div> when risk_indicators empty");
    }

    @Test
    void independent_verification_block_renders_shell_command() {
        String html = htmlString(sample);
        assertTrue(html.contains("Independent Verification"));
        assertTrue(html.contains("carvetrace verify"));
        assertTrue(html.contains("ma.aryamind:carvetrace-verify"));
    }

    // ------------------------------------------------------------------
    // Sample data
    // ------------------------------------------------------------------

    private static AiEvidenceCoverageReport signedRichReport() throws Exception {
        AiEvidenceCoverageReport unsigned =
                bareReport()
                        .privacyMode("auditor")
                        .operationalSummary(richSummary())
                        .representativeSample(richSample())
                        .tsaCoverage(richTsaCoverage())
                        .frameworkMapping(richFrameworkMapping())
                        .build();
        Attestation att =
                AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        return unsigned.toBuilder().setAttestation(att).build();
    }

    private static AiEvidenceCoverageBuilder bareReport() {
        return new AiEvidenceCoverageBuilder()
                .producerId("acme-payments")
                .producerKeyFingerprint(fingerprint)
                .period(1_700_000_000_000L, 1_710_000_000_000L)
                .generatedAtHlc(1_711_000_000_000L)
                .generatedByOperatorPseudonym("a".repeat(64))
                .verdict(verdict("12.1", "COVERED", "Chain emission"))
                .verdict(verdict("12.2a", "PARTIAL", "OperatorIdentity present 80%"))
                .verdict(verdict("12.2b", "GAP", "No dataset reference"));
    }

    private static ArticleVerdict verdict(String ref, String v, String mech) {
        return ArticleVerdict.newBuilder()
                .setArticleReference(ref)
                .setVerdict(v)
                .setMechanism(mech)
                .setEventsCount(10)
                .build();
    }

    private static OperationalSummary richSummary() {
        return OperationalSummary.newBuilder()
                .setTotalEvents(1000L)
                .addCountsByEventType(
                        OperationalSummary.EventTypeCount.newBuilder()
                                .setEventType("aa".repeat(32))
                                .setCount(900L)
                                .build())
                .setOversightCoverageRate(0.45)
                .addRiskIndicators(
                        OperationalSummary.RiskIndicator.newBuilder()
                                .setIndicatorType("decisions_without_oversight")
                                .setCount(550L)
                                .addSampleEventHashes(ByteString.copyFrom(fill32((byte) 0x99)))
                                .build())
                .build();
    }

    private static RepresentativeSample richSample() {
        return RepresentativeSample.newBuilder()
                .setSamplingStrategy("most_recent")
                .setSampleSize(1)
                .addSamples(
                        RepresentativeSample.SampleDecision.newBuilder()
                                .setChainSeq(999L)
                                .setEventHash(ByteString.copyFrom(fill32((byte) 0xAB)))
                                .setTimestampIso("2026-05-20T12:34:56Z")
                                .setActor(
                                        Actor.newBuilder()
                                                .setType("ai_system")
                                                .setId("fraud-scorer")
                                                .setVersion("3.2.0")
                                                .build())
                                .setSubject(
                                        Subject.newBuilder()
                                                .setType("transaction")
                                                .setPseudonymizedId("hmac-abc")
                                                .build())
                                .setDecision(
                                        Decision.newBuilder()
                                                .setSelectedOption("approved")
                                                .setConfidence(0.94)
                                                .build())
                                .build())
                .build();
    }

    private static TsaCoverage richTsaCoverage() {
        return TsaCoverage.newBuilder()
                .setAnchorCount(30)
                .setCadence("daily")
                .setCoverageFraction(1.0)
                .setMaxEventToFirstAnchorGapMillis(3_600_000L)
                .build();
    }

    private static FrameworkMapping richFrameworkMapping() {
        return FrameworkMapping.newBuilder()
                .setEuAiAct(
                        FrameworkMapping.Article12Mapping.newBuilder()
                                .addSubsectionsCovered("12.1")
                                .addEventsPerSubsection(50)
                                .build())
                .build();
    }

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static String htmlString(RenderedAiEvidenceCoverageReport r) {
        return new String(AiEvidenceCoverageHtmlRenderer.render(r), StandardCharsets.UTF_8);
    }

    private static String mdString(RenderedAiEvidenceCoverageReport r) {
        return new String(AiEvidenceCoverageMarkdownRenderer.render(r), StandardCharsets.UTF_8);
    }
}
