/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.report.proto.Actor;
import com.carvetrace.protocol.report.proto.Decision;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.protocol.report.proto.OperationalSummary;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.Subject;
import com.carvetrace.protocol.report.proto.TsaCoverage;
import com.carvetrace.verify.annex_iv.AiDecisionAuditBuilder;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 4a — pins the new section behaviours of the rewritten audit
 * renderers : privacy-mode badge, top-of-page risk callout, Temporal Attestation Coverage,
 * Operational Summary aggregates, Representative Decisions table, Framework Mapping, Independent
 * Verification block.
 *
 * <p>Each test exercises BOTH the HTML and Markdown renderers so the layout stays in lock-step.
 */
class AiDecisionAuditRichSectionsTest {

    @Test
    void privacy_mode_auditor_badge_renders_in_html_and_markdown() {
        AiDecisionAuditReport r = baseReport().toBuilder().setPrivacyMode("auditor").build();
        String html = htmlOf(r);
        assertTrue(html.contains("privacy-badge"), "html must carry privacy-badge css class");
        assertTrue(html.contains("auditor"), "html must surface the auditor mode text");
        String md = mdOf(r);
        assertTrue(md.contains("[AUDITOR]"), "markdown must surface the privacy mode in title");
    }

    @Test
    void privacy_mode_absent_does_not_render_badge() {
        // The CSS .privacy-badge class always lives in <style> ; the actual rendered <span>
        // element only appears when privacy_mode is set. Assert on the element, not the class.
        AiDecisionAuditReport r = baseReport();
        String html = htmlOf(r);
        assertFalse(
                html.contains("<span class=\"privacy-badge"),
                "no badge <span> when privacy_mode is empty");
    }

    @Test
    void risk_callout_renders_at_top_when_indicators_present_html() {
        OperationalSummary os =
                OperationalSummary.newBuilder()
                        .setTotalEvents(100L)
                        .addRiskIndicators(
                                OperationalSummary.RiskIndicator.newBuilder()
                                        .setIndicatorType("decisions_without_oversight")
                                        .setCount(60L)
                                        .addSampleEventHashes(
                                                ByteString.copyFrom(fill32((byte) 0x99)))
                                        .build())
                        .build();
        AiDecisionAuditReport r = baseReport().toBuilder().setOperationalSummary(os).build();
        String html = htmlOf(r);
        int callout = html.indexOf("risk-callout");
        int summary = html.indexOf("Operational Summary");
        assertTrue(callout > 0, "risk callout div must render");
        assertTrue(summary > 0, "operational summary heading must render");
        assertTrue(
                callout < summary,
                "risk callout MUST appear ABOVE the Operational Summary (Q5 anti-pattern guard)");
        assertTrue(html.contains("decisions_without_oversight"), "indicator type rendered");
        assertTrue(html.contains("60 occurrences"), "indicator count rendered");
    }

    @Test
    void risk_callout_renders_in_markdown_above_operational_summary() {
        OperationalSummary os =
                OperationalSummary.newBuilder()
                        .setTotalEvents(100L)
                        .addRiskIndicators(
                                OperationalSummary.RiskIndicator.newBuilder()
                                        .setIndicatorType("anomaly_flagged")
                                        .setCount(7L)
                                        .build())
                        .build();
        AiDecisionAuditReport r = baseReport().toBuilder().setOperationalSummary(os).build();
        String md = mdOf(r);
        int callout = md.indexOf("Risk indicators surfaced");
        int summary = md.indexOf("## Operational Summary");
        assertTrue(callout > 0, "risk callout heading must render");
        assertTrue(summary > 0, "operational summary heading must render");
        assertTrue(callout < summary, "risk callout MUST appear ABOVE the Operational Summary");
        assertTrue(md.contains("anomaly_flagged"), "indicator type rendered");
    }

    @Test
    void risk_callout_absent_when_no_indicators() {
        // The CSS .risk-callout class always lives in <style> ; the actual rendered <div>
        // element only appears when risk_indicators is non-empty.
        OperationalSummary os = OperationalSummary.newBuilder().setTotalEvents(100L).build();
        AiDecisionAuditReport r = baseReport().toBuilder().setOperationalSummary(os).build();
        assertFalse(
                htmlOf(r).contains("<div class=\"risk-callout"),
                "no callout <div> when no indicators");
        assertFalse(mdOf(r).contains("Risk indicators surfaced"), "no md callout");
    }

    @Test
    void temporal_attestation_coverage_section_renders() {
        TsaCoverage tc =
                TsaCoverage.newBuilder()
                        .setAnchorCount(30)
                        .setCadence("daily")
                        .setCoverageFraction(1.0)
                        .setMaxEventToFirstAnchorGapMillis(3_600_000L)
                        .setReAnchorTriggered(true)
                        .build();
        AiDecisionAuditReport r = baseReport().toBuilder().setTsaCoverage(tc).build();
        String html = htmlOf(r);
        assertTrue(html.contains("Temporal Attestation Coverage"), "section heading");
        assertTrue(html.contains("daily"), "cadence rendered");
        assertTrue(html.contains("100.00 %"), "coverage_fraction rendered as percent");
        String md = mdOf(r);
        assertTrue(md.contains("## Temporal Attestation Coverage"), "md heading");
        assertTrue(md.contains("`daily`"), "md cadence backtick-formatted");
    }

    @Test
    void temporal_attestation_coverage_section_absent_when_proto_unset() {
        AiDecisionAuditReport r = baseReport();
        assertFalse(htmlOf(r).contains("Temporal Attestation Coverage"));
        assertFalse(mdOf(r).contains("Temporal Attestation Coverage"));
    }

    @Test
    void representative_decisions_table_renders_decoded_fields() {
        RepresentativeSample rs =
                RepresentativeSample.newBuilder()
                        .setSamplingStrategy("most_recent")
                        .setSampleSize(1)
                        .addSamples(
                                RepresentativeSample.SampleDecision.newBuilder()
                                        .setChainSeq(99L)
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
        AiDecisionAuditReport r = baseReport().toBuilder().setRepresentativeSample(rs).build();
        String html = htmlOf(r);
        assertTrue(html.contains("Representative Decisions"), "section heading");
        assertTrue(html.contains("most_recent"), "strategy rendered");
        assertTrue(html.contains("fraud-scorer"), "actor.id rendered");
        assertTrue(html.contains("approved"), "decision.selected_option rendered");
        String md = mdOf(r);
        assertTrue(md.contains("## Representative Decisions"));
        assertTrue(md.contains("fraud-scorer"));
    }

    @Test
    void framework_mapping_section_renders_article12_subsections() {
        FrameworkMapping fm =
                FrameworkMapping.newBuilder()
                        .setEuAiAct(
                                FrameworkMapping.Article12Mapping.newBuilder()
                                        .addSubsectionsCovered("12.1")
                                        .addSubsectionsCovered("12.2(a)")
                                        .addEventsPerSubsection(50)
                                        .addEventsPerSubsection(20)
                                        .build())
                        .setNistAiRmf(
                                FrameworkMapping.NistAiRmfMapping.newBuilder()
                                        .addFunctionsCovered("MAP")
                                        .addFunctionsCovered("MEASURE")
                                        .build())
                        .build();
        AiDecisionAuditReport r = baseReport().toBuilder().setFrameworkMapping(fm).build();
        String html = htmlOf(r);
        assertTrue(html.contains("Framework Mapping"));
        assertTrue(html.contains("12.1"));
        assertTrue(html.contains("12.2(a)"));
        assertTrue(html.contains("MAP, MEASURE"));
        String md = mdOf(r);
        assertTrue(md.contains("## Framework Mapping"));
        assertTrue(md.contains("MAP, MEASURE"));
    }

    @Test
    void independent_verification_block_renders_with_shell_command() {
        AiDecisionAuditReport r = baseReport();
        String html = htmlOf(r);
        assertTrue(html.contains("Independent Verification"), "section heading");
        assertTrue(html.contains("carvetrace verify"), "shell command rendered");
        assertTrue(html.contains("ma.aryamind:carvetrace-verify"), "Maven coords rendered");
        String md = mdOf(r);
        assertTrue(md.contains("## Independent Verification"));
        assertTrue(md.contains("carvetrace verify"));
        assertTrue(md.contains("`ma.aryamind:carvetrace-verify`"));
    }

    @Test
    void html_render_is_byte_reproducible_with_rich_fields() {
        AiDecisionAuditReport r =
                baseReport().toBuilder()
                        .setPrivacyMode("auditor")
                        .setOperationalSummary(
                                OperationalSummary.newBuilder()
                                        .setTotalEvents(1000L)
                                        .setOversightCoverageRate(0.5)
                                        .build())
                        .build();
        byte[] a = AiDecisionAuditHtmlRenderer.render(new RenderedAiDecisionAuditReport(r));
        byte[] b = AiDecisionAuditHtmlRenderer.render(new RenderedAiDecisionAuditReport(r));
        org.junit.jupiter.api.Assertions.assertArrayEquals(
                a, b, "rich-field HTML must remain byte-reproducible");
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static AiDecisionAuditReport baseReport() {
        return new AiDecisionAuditBuilder()
                .supplementId("test-report")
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
                        fill32((byte) 0x42),
                        "postgres-prod")
                .oversightStats(HumanOversightStatistics.getDefaultInstance())
                .auditTrail(
                        AuditTrailIntegrity.newBuilder()
                                .setRangeMerkleRoot(ByteString.copyFrom(fill32((byte) 0x10)))
                                .setRangeFirstSeq(0L)
                                .setRangeLastSeq(999L)
                                .setIntegrityVerdict("VERIFIED")
                                .build())
                .inferenceStats(InferenceStatistics.getDefaultInstance())
                .build();
    }

    private static String htmlOf(AiDecisionAuditReport r) {
        return new String(
                AiDecisionAuditHtmlRenderer.render(new RenderedAiDecisionAuditReport(r)),
                StandardCharsets.UTF_8);
    }

    private static String mdOf(AiDecisionAuditReport r) {
        return new String(
                AiDecisionAuditMarkdownRenderer.render(new RenderedAiDecisionAuditReport(r)),
                StandardCharsets.UTF_8);
    }

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }
}
