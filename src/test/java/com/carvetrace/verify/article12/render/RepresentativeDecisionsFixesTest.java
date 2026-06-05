/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Actor;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.Decision;
import com.carvetrace.protocol.report.proto.HumanOversight;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.Subject;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.LAW_INDEPENDENCE Phase D — pins the Representative Decisions table fixes.
 *
 * <p>Pre-D the rendered table emitted "{option} (conf NaN)" when the decoder couldn't extract a
 * confidence, "unknown / ``" when the subject was unclassifiable AND the pseudonym was empty, and
 * "{action} by {reviewer}" with no timestamp link back to the oversight event. Post-D, all three
 * drop to honest forms: "(conf —)" / "—" / "{action} by {reviewer} @ {iso-ts}".
 */
class RepresentativeDecisionsFixesTest {

    private static AiEvidenceCoverageReport withSamples(RepresentativeSample.SampleDecision... ds) {
        RepresentativeSample.Builder rs =
                RepresentativeSample.newBuilder()
                        .setSamplingStrategy("most_recent")
                        .setSampleSize(ds.length);
        for (RepresentativeSample.SampleDecision d : ds) rs.addSamples(d);
        return AiEvidenceCoverageReport.newBuilder()
                .setSchemaVersion("carvetrace.ai-evidence-coverage.v1")
                .setRepresentativeSample(rs.build())
                .build();
    }

    private static RepresentativeSample.SampleDecision sample(
            String subjectType,
            String subjectPseudo,
            String option,
            double confidence,
            boolean withOversight,
            String oversightAction,
            String oversightReviewer,
            String oversightTs) {
        RepresentativeSample.SampleDecision.Builder b =
                RepresentativeSample.SampleDecision.newBuilder()
                        .setChainSeq(1L)
                        .setEventHash(ByteString.copyFrom(new byte[32]))
                        .setTimestampIso("2026-06-05T12:00:00Z")
                        // Phase D2 — event_type drives the dossier classifier ; ai.inference is
                        // what makes a row eligible for the per-decision dossier section.
                        .setEventType("ai.inference")
                        .setActor(
                                Actor.newBuilder()
                                        .setId("scoring-svc")
                                        .setType("ai_system")
                                        .build())
                        .setSubject(
                                Subject.newBuilder()
                                        .setType(subjectType)
                                        .setPseudonymizedId(subjectPseudo)
                                        .build())
                        .setDecision(
                                Decision.newBuilder()
                                        .setSelectedOption(option)
                                        .setConfidence(confidence)
                                        .build());
        if (withOversight) {
            b.setOversight(
                    HumanOversight.newBuilder()
                            .setAction(oversightAction)
                            .setReviewerPseudonym(oversightReviewer)
                            .setTimestampIso(oversightTs)
                            .build());
        }
        return b.build();
    }

    @Test
    void nan_confidence_renders_as_dash_not_NaN_literal() {
        AiEvidenceCoverageReport r =
                withSamples(
                        sample("applicant", "abc123", "approved", Double.NaN, false, "", "", ""));
        String md =
                new String(
                        AiEvidenceCoverageMarkdownRenderer.render(
                                new RenderedAiEvidenceCoverageReport(r)),
                        StandardCharsets.UTF_8);
        assertFalse(
                md.contains("NaN"),
                "Markdown MUST NOT leak literal 'NaN' into the Representative Decisions cell");
        assertTrue(
                md.contains("(conf —)"),
                "Markdown MUST emit '(conf —)' when the decoder returns NaN — got :\n" + md);
        String html =
                new String(
                        AiEvidenceCoverageHtmlRenderer.render(
                                new RenderedAiEvidenceCoverageReport(r)),
                        StandardCharsets.UTF_8);
        assertFalse(
                html.contains("NaN"),
                "HTML MUST NOT leak literal 'NaN' into the Representative Decisions cell");
        assertTrue(html.contains("(conf —)"), "HTML MUST emit '(conf —)' for NaN");
    }

    @Test
    void empty_subject_renders_as_dash_not_unknown_slash_empty() {
        AiEvidenceCoverageReport r =
                withSamples(sample("unknown", "", "approved", 0.5, false, "", "", ""));
        String md =
                new String(
                        AiEvidenceCoverageMarkdownRenderer.render(
                                new RenderedAiEvidenceCoverageReport(r)),
                        StandardCharsets.UTF_8);
        assertFalse(
                md.contains("unknown / ``"),
                "Markdown MUST NOT emit 'unknown / ``' when type is unknown AND pseudonym is"
                        + " empty — that's reader-hostile noise. Got :\n"
                        + md);
        assertFalse(
                md.contains("unknown /"),
                "Markdown MUST NOT emit 'unknown /' prefix for an empty subject");
    }

    @Test
    void oversight_cell_carries_action_reviewer_and_timestamp_link() {
        AiEvidenceCoverageReport r =
                withSamples(
                        sample(
                                "applicant",
                                "abcdef0123456789",
                                "approved",
                                0.87,
                                true,
                                "approve",
                                "reviewer-1234567890",
                                "2026-06-05T12:30:00Z"));
        String md =
                new String(
                        AiEvidenceCoverageMarkdownRenderer.render(
                                new RenderedAiEvidenceCoverageReport(r)),
                        StandardCharsets.UTF_8);
        // Phase D2 — the dossier layout uses uppercase verdict ("APPROVE") followed by
        // "by reviewer" + the ISO timestamp on the link-back line.
        assertTrue(
                md.contains("APPROVE") && md.contains("by reviewer"),
                "Markdown MUST surface oversight action + reviewer in the dossier block ; got :\n"
                        + md);
        assertTrue(
                md.contains("2026-06-05T12:30:00Z"),
                "Markdown MUST surface oversight timestamp as the link-back handle into the"
                        + " Human-oversight verified section");
    }
}
