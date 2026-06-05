/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.OperationalSummary;
import com.carvetrace.verify.article12.AiEvidenceCoverageBuilder;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

/**
 * Render-time decoration guards (B1 / B4 / A2 from the dashboard-and-report decoding chantier
 * 2026-05-25) :
 *
 * <ul>
 *   <li><b>B1</b> — {@code OperationalSummary.counts_by_event_type} is keyed by hash hex in the
 *       signed proto (RichReportComputer keys by {@code schemaHashHex}) ; the HTML / MD renderers
 *       must consult {@link com.carvetrace.verify.article12.classifier.EventTypeClassifier} to
 *       project hex → human-readable label at render time. Unknown hashes must surface as truncated
 *       hex (faithful representation).
 *   <li><b>B4</b> — {@code OperationalSummary.model_distribution.model_version} carries the hex of
 *       {@code AiInferenceEvent.model_version_hash} when the producer didn't emit a semver. That
 *       64-char hex is illegible in an auditor table — replace with "—". Real semvers pass through.
 *   <li><b>A2</b> — {@code OperationalSummary.outcome_distribution} surfaces the sentinel {@code
 *       "undecoded_schema_hash=…"} for event types without a registered outcome-extractor (dataset,
 *       bias, retention, session, …). These aren't decisions ; filter them out of the visible
 *       outcomes table.
 * </ul>
 *
 * <p>Signed proto is strictly unchanged in all three cases — these tests assert presentation-only
 * decoration. The proto-binary embedded inside the rendered output retains the hex / sentinel
 * exactly as signed (verifier consumes the {@code .pb}, not the rendered text).
 */
class AiEvidenceCoverageRendererDecodingTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void html_event_type_hex_resolves_to_label_via_classifier() {
        String html = renderHtml(reportWithKnownAndUnknownEventTypes());
        assertTrue(
                html.contains("ai.inference"),
                "AI_INFERENCE schema_hash MUST surface as 'ai.inference' label, not hex");
        assertFalse(
                html.contains(HEX.formatHex(LifecycleSchemaHashes.AI_INFERENCE).substring(0, 16)),
                "AI_INFERENCE hex prefix MUST NOT appear in the visible event-type table");
        // Unknown hash : not in registry → still surfaces (truncated) as hex, faithful.
        assertTrue(
                html.contains("deadbeefdeadbeef"),
                "unknown hash MUST fall back to truncated hex when registry has no entry");
    }

    @Test
    void md_event_type_hex_resolves_to_label_via_classifier() {
        String md = renderMd(reportWithKnownAndUnknownEventTypes());
        assertTrue(md.contains("ai.inference"), "MD : registry hit");
        assertFalse(
                md.contains(HEX.formatHex(LifecycleSchemaHashes.AI_INFERENCE).substring(0, 16)),
                "MD : registered hex prefix absent");
    }

    @Test
    void html_strips_hex_model_version_replacing_with_dash() {
        String html = renderHtml(reportWithMixedModelVersions());
        // The 64-char hex placeholder must not survive into the visible table.
        assertFalse(
                html.contains("cf".repeat(32)),
                "64-char hex model_version MUST be stripped from the visible model table");
        // The real semver passes through.
        assertTrue(html.contains("2.0.0"), "real semver model_version MUST pass through");
        // The replacement marker must appear once for the stripped row.
        assertTrue(html.contains("—"), "stripped hex version MUST render as em-dash placeholder");
    }

    @Test
    void md_strips_hex_model_version_replacing_with_dash() {
        String md = renderMd(reportWithMixedModelVersions());
        assertFalse(md.contains("cf".repeat(32)), "MD : hex version stripped");
        assertTrue(md.contains("2.0.0"), "MD : semver pass-through");
    }

    @Test
    void html_filters_sentinel_undecoded_schema_hash_outcomes() {
        String html = renderHtml(reportWithSentinelOutcomes());
        assertFalse(
                html.contains("undecoded_schema_hash="),
                "sentinel outcomes MUST be filtered from the visible outcome table");
        assertTrue(html.contains("approved"), "real outcomes MUST pass through");
    }

    @Test
    void md_filters_sentinel_undecoded_schema_hash_outcomes() {
        String md = renderMd(reportWithSentinelOutcomes());
        assertFalse(md.contains("undecoded_schema_hash="), "MD : sentinel filtered");
        assertTrue(md.contains("approved"), "MD : real outcome present");
    }

    @Test
    void html_actor_cell_strips_hex_version_and_handles_empty_fields() {
        String html = renderHtml(reportWithMixedActorSamples());
        // hex version stripped → no 64-char hex string in body
        assertFalse(html.contains("cf".repeat(32)), "Actor hex version MUST be stripped");
        // semver passes through
        assertTrue(html.contains("acme/scorer v2.0.0"), "real semver passes through actor cell");
        // empty actor.id + non-empty type → "— (human)" instead of " v (human)"
        assertTrue(html.contains("— (human)"), "empty actor.id renders as em-dash");
        assertFalse(
                html.contains(" v (human)"),
                "old 'v (human)' artefact MUST NOT appear (was the B4-surface-2 bug)");
    }

    @Test
    void md_actor_cell_strips_hex_version_and_handles_empty_fields() {
        String md = renderMd(reportWithMixedActorSamples());
        assertFalse(md.contains("cf".repeat(32)), "MD : actor hex version stripped");
        assertTrue(md.contains("acme/scorer v2.0.0"), "MD : semver pass-through");
        assertTrue(md.contains("— (human)"), "MD : empty actor.id em-dash");
        assertFalse(md.contains(" v (human)"), "MD : old 'v (human)' artefact absent");
    }

    @Test
    void html_omits_outcome_section_when_only_sentinels_present() {
        // When every outcome is a sentinel, the section should disappear rather than render an
        // empty table — the surrounding section heading "Decision outcome distribution" would be
        // misleading next to no rows.
        AiEvidenceCoverageReport bare =
                bareReport()
                        .operationalSummary(
                                OperationalSummary.newBuilder()
                                        .setTotalEvents(5)
                                        .setOversightCoverageRate(0.0)
                                        .addOutcomeDistribution(
                                                OperationalSummary.DecisionOutcomeDistribution
                                                        .newBuilder()
                                                        .setOutcome(
                                                                "undecoded_schema_hash=aabbccdd…")
                                                        .setCount(5)
                                                        .build())
                                        .build())
                        .build();
        String html = renderHtml(bare);
        assertFalse(
                html.contains("Decision outcome distribution"),
                "outcome section MUST be omitted when every entry is a sentinel");
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static AiEvidenceCoverageReport reportWithKnownAndUnknownEventTypes() {
        return bareReport()
                .operationalSummary(
                        OperationalSummary.newBuilder()
                                .setTotalEvents(10)
                                .addCountsByEventType(
                                        OperationalSummary.EventTypeCount.newBuilder()
                                                .setEventType(
                                                        HEX.formatHex(
                                                                LifecycleSchemaHashes.AI_INFERENCE))
                                                .setCount(7)
                                                .build())
                                .addCountsByEventType(
                                        OperationalSummary.EventTypeCount.newBuilder()
                                                .setEventType("deadbeef".repeat(8))
                                                .setCount(3)
                                                .build())
                                .build())
                .build();
    }

    private static AiEvidenceCoverageReport reportWithMixedModelVersions() {
        return bareReport()
                .operationalSummary(
                        OperationalSummary.newBuilder()
                                .setTotalEvents(2)
                                .addModelDistribution(
                                        OperationalSummary.ModelDistribution.newBuilder()
                                                .setModelId("facebook/bart-large-mnli")
                                                .setModelVersion("cf".repeat(32))
                                                .setEventCount(1)
                                                .build())
                                .addModelDistribution(
                                        OperationalSummary.ModelDistribution.newBuilder()
                                                .setModelId("acme/scorer")
                                                .setModelVersion("2.0.0")
                                                .setEventCount(1)
                                                .build())
                                .build())
                .build();
    }

    private static AiEvidenceCoverageReport reportWithSentinelOutcomes() {
        return bareReport()
                .operationalSummary(
                        OperationalSummary.newBuilder()
                                .setTotalEvents(3)
                                .addOutcomeDistribution(
                                        OperationalSummary.DecisionOutcomeDistribution.newBuilder()
                                                .setOutcome("approved")
                                                .setCount(2)
                                                .build())
                                .addOutcomeDistribution(
                                        OperationalSummary.DecisionOutcomeDistribution.newBuilder()
                                                .setOutcome("undecoded_schema_hash=abcdef0123…")
                                                .setCount(1)
                                                .build())
                                .build())
                .build();
    }

    private static AiEvidenceCoverageReport reportWithMixedActorSamples() {
        // Three samples : (1) facebook model with hex version, (2) acme model with semver,
        // (3) human-oversight event with empty actor.id+version.
        return bareReport()
                .representativeSample(
                        com.carvetrace.protocol.report.proto.RepresentativeSample.newBuilder()
                                .setSamplingStrategy("most_recent")
                                .setSampleSize(3)
                                .addSamples(
                                        sample(
                                                "facebook/bart-large-mnli",
                                                "cf".repeat(32),
                                                "ai_system"))
                                .addSamples(sample("acme/scorer", "2.0.0", "ai_system"))
                                .addSamples(sample("", "", "human"))
                                .build())
                .build();
    }

    private static com.carvetrace.protocol.report.proto.RepresentativeSample.SampleDecision sample(
            String id, String version, String type) {
        return com.carvetrace.protocol.report.proto.RepresentativeSample.SampleDecision.newBuilder()
                .setChainSeq(1L)
                .setEventHash(com.google.protobuf.ByteString.copyFrom(new byte[32]))
                .setTimestampIso("2026-05-26T00:00:00Z")
                // Phase D2 — event_type must be set for the dossier classifier to admit the row.
                // The "human" actor.type still classifies as OVERSIGHT_STANDALONE per the
                // fallback ; the others are inference rows.
                .setEventType("human".equals(type) ? "ai.oversight" : "ai.inference")
                .setActor(
                        com.carvetrace.protocol.report.proto.Actor.newBuilder()
                                .setType(type)
                                .setId(id)
                                .setVersion(version)
                                .build())
                .setSubject(
                        com.carvetrace.protocol.report.proto.Subject.newBuilder()
                                .setType("transaction")
                                .setPseudonymizedId("abc")
                                .build())
                .setDecision(
                        com.carvetrace.protocol.report.proto.Decision.newBuilder()
                                .setSelectedOption("approved")
                                .setConfidence(0.9)
                                .build())
                .build();
    }

    private static AiEvidenceCoverageBuilder bareReport() {
        return new AiEvidenceCoverageBuilder()
                .producerId("test-producer")
                .producerKeyFingerprint(new byte[32])
                .period(1_700_000_000_000L, 1_710_000_000_000L)
                .generatedAtHlc(1_711_000_000_000L);
    }

    private static String renderHtml(AiEvidenceCoverageReport r) {
        return new String(
                AiEvidenceCoverageHtmlRenderer.render(new RenderedAiEvidenceCoverageReport(r)),
                StandardCharsets.UTF_8);
    }

    private static String renderMd(AiEvidenceCoverageReport r) {
        return new String(
                AiEvidenceCoverageMarkdownRenderer.render(new RenderedAiEvidenceCoverageReport(r)),
                StandardCharsets.UTF_8);
    }
}
