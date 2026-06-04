/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.BiasMonitoringSummary;
import com.carvetrace.protocol.annex_iv.proto.BiometricMatchStatistics;
import com.carvetrace.protocol.annex_iv.proto.DatasetReferenceSummary;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.annex_iv.proto.ModelRegistrationSummary;
import com.carvetrace.protocol.annex_iv.proto.OperatorActivityStatistics;
import com.carvetrace.protocol.annex_iv.proto.TamperingObservation;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.protocol.report.proto.OperationalSummary;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.protocol.report.proto.TsaCoverage;
import com.carvetrace.verify.article12.classifier.RenderDecorations;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.TreeMap;

/**
 * Markdown renderer for a {@link RenderedAiDecisionAuditReport}. Same 8-section layout as {@link
 * AiDecisionAuditHtmlRenderer} (RICH_REPORTS Phase 4a) in Markdown tables, with the supplement
 * bytes fenced between explicit delimiters so the verifier can locate them without parsing
 * arbitrary Markdown.
 *
 * <p>Reproducibility : same {@link RenderedAiDecisionAuditReport} → byte-identical bytes.
 */
public final class AiDecisionAuditMarkdownRenderer {

    public static final String ATTESTATION_BEGIN = "[CARVETRACE-ANNEX-IV-ATTESTATION-BEGIN";
    public static final String ATTESTATION_END = "CARVETRACE-ANNEX-IV-ATTESTATION-END]";

    private AiDecisionAuditMarkdownRenderer() {}

    public static byte[] render(RenderedAiDecisionAuditReport rendered) {
        return renderText(rendered).getBytes(StandardCharsets.UTF_8);
    }

    public static String renderText(RenderedAiDecisionAuditReport rendered) {
        AiDecisionAuditReport s = rendered.supplement();
        StringBuilder sb = new StringBuilder(16384);
        renderHeader(sb, s);
        renderRiskCallout(sb, s); // Q5 — above Operational Summary.
        renderCryptographicIntegrity(sb, s);
        renderTemporalAttestationCoverage(sb, s);
        renderOperationalSummary(sb, s);
        renderRepresentativeDecisions(sb, s);
        renderFrameworkMapping(sb, s);
        renderIndependentVerification(sb, s);
        renderEmbeddedAttestation(sb, s);
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Section 1 — Header
    // ------------------------------------------------------------------

    private static void renderHeader(StringBuilder sb, AiDecisionAuditReport s) {
        sb.append("# AI Decision Audit Report");
        if (!s.getPrivacyMode().isEmpty()) {
            sb.append(" `[")
                    .append(s.getPrivacyMode().toUpperCase(java.util.Locale.ROOT))
                    .append("]`");
        }
        sb.append("\n\n");
        String verdict = s.getAuditTrail().getIntegrityVerdict();
        sb.append("**Integrity verdict :** `")
                .append(verdict.isEmpty() ? "UNKNOWN" : verdict)
                .append("`\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Report ID | `").append(s.getSupplementId()).append("` |\n");
        sb.append("| Schema version | `").append(s.getSchemaVersion()).append("` |\n");
        sb.append("| Period from HLC | ").append(s.getPeriodFromHlc()).append(" |\n");
        sb.append("| Period to HLC | ").append(s.getPeriodToHlc()).append(" |\n");
        if (!s.getPeriodFromUtc().isEmpty()) {
            sb.append("| Period from UTC | ").append(s.getPeriodFromUtc()).append(" |\n");
        }
        if (!s.getPeriodToUtc().isEmpty()) {
            sb.append("| Period to UTC | ").append(s.getPeriodToUtc()).append(" |\n");
        }
        sb.append("| Generated at HLC | ").append(s.getGeneratedAtHlc()).append(" |\n");
        if (!s.getGeneratedAtUtc().isEmpty()) {
            sb.append("| Generated at UTC | ").append(s.getGeneratedAtUtc()).append(" |\n");
        }
        sb.append("| Producer ID | `").append(s.getProducerId()).append("` |\n");
        if (!s.getProducerDisplayName().isEmpty()) {
            sb.append("| Display name | ").append(s.getProducerDisplayName()).append(" |\n");
        }
        if (!s.getOperatorOrgId().isEmpty()) {
            sb.append("| Operator org | `").append(s.getOperatorOrgId()).append("` |\n");
        }
        if (s.getProducerShardId() != 0) {
            sb.append("| Shard ID | ").append(s.getProducerShardId()).append(" |\n");
        }
        if (!s.getSourceName().isEmpty()) {
            sb.append("| Source name | `").append(s.getSourceName()).append("` |\n");
        }
        sb.append("\n");
    }

    // ------------------------------------------------------------------
    // Risk callout (Q5) — top-of-page above Operational Summary
    // ------------------------------------------------------------------

    private static void renderRiskCallout(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasOperationalSummary()) return;
        OperationalSummary os = s.getOperationalSummary();
        if (os.getRiskIndicatorsCount() == 0) return;
        sb.append("## ⚠ Risk indicators surfaced\n\n");
        sb.append(
                "> The following risk indicators were detected during this period."
                        + " They are surfaced PROMINENTLY regardless of which decisions ended up in"
                        + " the representative sample.\n\n");
        for (OperationalSummary.RiskIndicator ri : os.getRiskIndicatorsList()) {
            sb.append("- **").append(ri.getIndicatorType()).append("** : ");
            sb.append(ri.getCount()).append(" occurrences");
            if (ri.getSampleEventHashesCount() > 0) {
                sb.append(" — sample hashes :");
                for (ByteString h : ri.getSampleEventHashesList()) {
                    sb.append(" `").append(shortHex(h)).append("`");
                }
            }
            sb.append("\n");
        }
        sb.append("\n");
    }

    // ------------------------------------------------------------------
    // Section 2 — Cryptographic Integrity Verification
    // ------------------------------------------------------------------

    private static void renderCryptographicIntegrity(StringBuilder sb, AiDecisionAuditReport s) {
        AuditTrailIntegrity a = s.getAuditTrail();
        sb.append("## Cryptographic Integrity Verification\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Producer key fingerprint | `")
                .append(hex(s.getProducerKeyFingerprint()))
                .append("` |\n");
        sb.append("| Range Merkle root | `")
                .append(shortHex(a.getRangeMerkleRoot()))
                .append("` |\n");
        sb.append("| Range first seq | ").append(a.getRangeFirstSeq()).append(" |\n");
        sb.append("| Range last seq | ").append(a.getRangeLastSeq()).append(" |\n");
        sb.append("| Pre-range chain head | `")
                .append(shortHex(a.getPreRangeChainHead()))
                .append("` |\n");
        sb.append("| Post-range chain head | `")
                .append(shortHex(a.getPostRangeChainHead()))
                .append("` |\n");
        sb.append("| Chain root at generation | `")
                .append(shortHex(a.getChainRootAtGeneration()))
                .append("` |\n");
        sb.append("| Total events in period | ").append(a.getTotalEventsInPeriod()).append(" |\n");
        sb.append("| TSA anchor count | ").append(s.getTsaAnchorsCount()).append(" |\n\n");
        if (s.getTsaAnchorsCount() > 0) {
            sb.append("| Provider | Anchor HLC | Chain head at anchor | Covers chain_seq |\n");
            sb.append("|---|---|---|---|\n");
            for (TsaAnchor t : s.getTsaAnchorsList()) {
                sb.append("| ")
                        .append(t.getTsaProvider())
                        .append(" | ")
                        .append(t.getAnchorTimeHlc())
                        .append(" | `")
                        .append(shortHex(t.getChainHeadAtAnchor()))
                        .append("` | ")
                        .append(t.getCoversChainSeqFrom())
                        .append(" → ")
                        .append(t.getCoversChainSeqTo())
                        .append(" |\n");
            }
            sb.append("\n");
        }
    }

    // ------------------------------------------------------------------
    // Section 3 — Temporal Attestation Coverage
    // ------------------------------------------------------------------

    private static void renderTemporalAttestationCoverage(
            StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasTsaCoverage()) return;
        TsaCoverage tc = s.getTsaCoverage();
        sb.append("## Temporal Attestation Coverage\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Anchor count | ").append(tc.getAnchorCount()).append(" |\n");
        sb.append("| Cadence declared | `").append(tc.getCadence()).append("` |\n");
        sb.append("| Coverage fraction | ")
                .append(formatPercent(tc.getCoverageFraction() * 100.0))
                .append(" % |\n");
        sb.append("| Max event → first anchor gap | ")
                .append(tc.getMaxEventToFirstAnchorGapMillis())
                .append(" ms |\n");
        sb.append("| Safety-net re-anchor triggered | ")
                .append(tc.getReAnchorTriggered() ? "yes" : "no")
                .append(" |\n\n");
    }

    // ------------------------------------------------------------------
    // Section 4 — Operational Summary
    // ------------------------------------------------------------------

    private static void renderOperationalSummary(StringBuilder sb, AiDecisionAuditReport s) {
        sb.append("## Operational Summary\n\n");
        renderOperationalSummaryAggregates(sb, s);
        renderModelsInPeriod(sb, s);
        renderDatasetsInPeriod(sb, s);
        renderBiasAndTampering(sb, s);
        renderHumanOversight(sb, s);
        renderInferenceStats(sb, s);
        renderBiometricStats(sb, s);
        renderOperatorStats(sb, s);
    }

    private static void renderOperationalSummaryAggregates(
            StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasOperationalSummary()) return;
        OperationalSummary os = s.getOperationalSummary();
        sb.append("### Decision counts\n\n");
        sb.append("Total events : ").append(os.getTotalEvents()).append("\n\n");
        if (os.getCountsByEventTypeCount() > 0) {
            // B1 — classifier-resolve hex schema_hash → label at render time.
            sb.append("| Event type | Count |\n|---|---|\n");
            for (OperationalSummary.EventTypeCount c : os.getCountsByEventTypeList()) {
                String label = RenderDecorations.eventTypeLabel(c.getEventType());
                boolean isHex = label.equals(c.getEventType());
                if (isHex) {
                    sb.append("| `").append(shortHexString(c.getEventType())).append("` | ");
                } else {
                    sb.append("| ").append(label).append(" | ");
                }
                sb.append(c.getCount()).append(" |\n");
            }
            sb.append("\n");
        }
        if (os.getModelDistributionCount() > 0) {
            sb.append("### Decision-emitting model distribution (decoded sample)\n\n");
            sb.append("| Model | Version | Count |\n|---|---|---|\n");
            for (OperationalSummary.ModelDistribution m : os.getModelDistributionList()) {
                sb.append("| ")
                        .append(m.getModelId())
                        .append(" | ")
                        .append(RenderDecorations.modelVersionOrDash(m.getModelVersion()))
                        .append(" | ")
                        .append(m.getEventCount())
                        .append(" |\n");
            }
            sb.append("\n");
        }
        // A2 — filter undecoded_schema_hash=... sentinel rows.
        java.util.List<OperationalSummary.DecisionOutcomeDistribution> outcomeRows =
                os.getOutcomeDistributionList().stream()
                        .filter(d -> !RenderDecorations.isUndecodedSentinel(d.getOutcome()))
                        .toList();
        if (!outcomeRows.isEmpty()) {
            sb.append("### Decision outcome distribution (decoded sample)\n\n");
            sb.append("| Outcome | Count |\n|---|---|\n");
            for (OperationalSummary.DecisionOutcomeDistribution d : outcomeRows) {
                sb.append("| ")
                        .append(d.getOutcome())
                        .append(" | ")
                        .append(d.getCount())
                        .append(" |\n");
            }
            sb.append("\n");
        }
        sb.append("**Oversight coverage rate :** ")
                .append(formatPercent(os.getOversightCoverageRate() * 100.0))
                .append(" %\n\n");
    }

    private static void renderModelsInPeriod(StringBuilder sb, AiDecisionAuditReport s) {
        if (s.getModelsInPeriodCount() == 0) return;
        sb.append("### Models registered in period\n\n");
        sb.append(
                "| Model ID | Version | Version hash | Domain | Status |"
                        + " Effective period (HLC) |\n");
        sb.append("|---|---|---|---|---|---|\n");
        for (ModelRegistrationSummary m : s.getModelsInPeriodList()) {
            sb.append("| ")
                    .append(m.getModelId())
                    .append(" | ")
                    .append(m.getModelVersion())
                    .append(" | `")
                    .append(shortHex(m.getModelVersionHash()))
                    .append("` | ")
                    .append(m.getApplicableToDomain())
                    .append(" | ")
                    .append(m.getRegistrationStatus())
                    .append(" | ")
                    .append(m.getEffectiveFromHlc())
                    .append(" → ")
                    .append(m.getEffectiveUntilHlc())
                    .append(" |\n");
        }
        sb.append("\n");
    }

    private static void renderDatasetsInPeriod(StringBuilder sb, AiDecisionAuditReport s) {
        if (s.getDatasetsInPeriodCount() == 0) return;
        sb.append("### Datasets referenced in period\n\n");
        sb.append("| Dataset ID | Version | Hash | Role | Personal data |\n");
        sb.append("|---|---|---|---|---|\n");
        for (DatasetReferenceSummary d : s.getDatasetsInPeriodList()) {
            sb.append("| ")
                    .append(d.getDatasetId())
                    .append(" | ")
                    .append(d.getDatasetVersion())
                    .append(" | `")
                    .append(shortHex(d.getDatasetHash()))
                    .append("` | ")
                    .append(d.getDatasetRole())
                    .append(" | ")
                    .append(d.getContainsPersonalData() ? "yes" : "no")
                    .append(" |\n");
        }
        sb.append("\n");
    }

    private static void renderBiasAndTampering(StringBuilder sb, AiDecisionAuditReport s) {
        if (s.getBiasObservationsCount() > 0) {
            sb.append("### Bias monitoring\n\n");
            sb.append("| Model | Period (HLC) | Metrics | Within threshold | Action taken |\n");
            sb.append("|---|---|---|---|---|\n");
            for (BiasMonitoringSummary b : s.getBiasObservationsList()) {
                sb.append("| ")
                        .append(b.getModelId())
                        .append(" | ")
                        .append(b.getMonitoringPeriodFromHlc())
                        .append(" → ")
                        .append(b.getMonitoringPeriodToHlc())
                        .append(" | ")
                        .append(b.getMetricsCount())
                        .append(" | ")
                        .append(b.getWithinThresholdCount())
                        .append(" | ")
                        .append(b.getActionTaken())
                        .append(" |\n");
            }
            sb.append("\n");
        }
        if (s.getTamperingObservationsCount() > 0) {
            sb.append("**TAMPERING OBSERVATIONS DETECTED (")
                    .append(s.getTamperingObservationsCount())
                    .append(")**\n\n");
            sb.append(
                    "| Detected at HLC | Type | First divergence seq | Resolved |"
                            + " Resolution event hash |\n");
            sb.append("|---|---|---|---|---|\n");
            for (TamperingObservation t : s.getTamperingObservationsList()) {
                sb.append("| ")
                        .append(t.getDetectedAtHlc())
                        .append(" | ")
                        .append(t.getDetectionType())
                        .append(" | ")
                        .append(t.getFirstDivergenceSeq())
                        .append(" | ")
                        .append(t.getResolved() ? "yes" : "no")
                        .append(" | `")
                        .append(shortHex(t.getResolutionEventHash()))
                        .append("` |\n");
            }
            sb.append("\n");
        }
    }

    private static void renderHumanOversight(StringBuilder sb, AiDecisionAuditReport s) {
        HumanOversightStatistics o = s.getOversightStats();
        if (o.getTotalInferencesInPeriod() == 0
                && o.getInferencesWithOversight() == 0
                && o.getOversightActionsApprove() == 0
                && o.getOversightActionsOverride() == 0
                && o.getOversightActionsReject() == 0
                && o.getDistinctReviewerFingerprintsCount() == 0) {
            return;
        }
        sb.append("### Human oversight statistics\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Total inferences in period | ")
                .append(o.getTotalInferencesInPeriod())
                .append(" |\n");
        sb.append("| Inferences with oversight | ")
                .append(o.getInferencesWithOversight())
                .append(" |\n");
        sb.append("| Oversight ratio (%) | ")
                .append(formatPercent(o.getOversightRatioPercent()))
                .append(" |\n");
        sb.append("| Actions — approve | ").append(o.getOversightActionsApprove()).append(" |\n");
        sb.append("| Actions — override | ").append(o.getOversightActionsOverride()).append(" |\n");
        sb.append("| Actions — reject | ").append(o.getOversightActionsReject()).append(" |\n");
        sb.append("| Distinct reviewers | ")
                .append(o.getDistinctReviewerFingerprintsCount())
                .append(" |\n\n");
    }

    private static void renderInferenceStats(StringBuilder sb, AiDecisionAuditReport s) {
        InferenceStatistics i = s.getInferenceStats();
        if (i.getTotalInferences() == 0
                && i.getInferencesByModelMap().isEmpty()
                && i.getDecisionsByOutcomeMap().isEmpty()) {
            return;
        }
        sb.append("### Inference statistics\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Total inferences | ").append(i.getTotalInferences()).append(" |\n");
        sb.append("| Average confidence | ")
                .append(formatDouble(i.getAvgConfidenceScore()))
                .append(" |\n");
        sb.append("| Low confidence count | ").append(i.getLowConfidenceCount()).append(" |\n\n");
        if (!i.getInferencesByModelMap().isEmpty()) {
            sb.append("| Model | Count |\n|---|---|\n");
            for (Map.Entry<String, Long> e :
                    new TreeMap<>(i.getInferencesByModelMap()).entrySet()) {
                sb.append("| ")
                        .append(e.getKey())
                        .append(" | ")
                        .append(e.getValue())
                        .append(" |\n");
            }
            sb.append("\n");
        }
        if (!i.getDecisionsByOutcomeMap().isEmpty()) {
            sb.append("| Outcome | Count |\n|---|---|\n");
            for (Map.Entry<String, Long> e :
                    new TreeMap<>(i.getDecisionsByOutcomeMap()).entrySet()) {
                sb.append("| ")
                        .append(e.getKey())
                        .append(" | ")
                        .append(e.getValue())
                        .append(" |\n");
            }
            sb.append("\n");
        }
    }

    private static void renderBiometricStats(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasBiometricStats()) return;
        BiometricMatchStatistics b = s.getBiometricStats();
        if (b.getTotalMatches() == 0) return;
        sb.append("### Biometric-match activity\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Total matches | ").append(b.getTotalMatches()).append(" |\n");
        sb.append("| Matches with oversight | ").append(b.getMatchesWithOversight()).append(" |\n");
        sb.append("| Real-time in public count | ")
                .append(b.getRealTimeInPublicCount())
                .append(" |\n\n");
    }

    private static void renderOperatorStats(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasOperatorStats()) return;
        OperatorActivityStatistics o = s.getOperatorStats();
        if (o.getTotalSessions() == 0) return;
        sb.append("### Operator-session activity\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Total sessions | ").append(o.getTotalSessions()).append(" |\n");
        sb.append("| Sessions with identified operator | ")
                .append(o.getSessionsWithIdentifiedOperator())
                .append(" |\n");
        sb.append("| Sessions without identified operator | ")
                .append(o.getSessionsWithoutIdentifiedOperator())
                .append(" |\n");
        sb.append("| Identification coverage (%) | ")
                .append(formatPercent(o.getIdentificationCoveragePercent()))
                .append(" |\n");
        sb.append("| Total handovers | ").append(o.getTotalHandovers()).append(" |\n\n");
    }

    // ------------------------------------------------------------------
    // Section 5 — Representative Decisions
    // ------------------------------------------------------------------

    private static void renderRepresentativeDecisions(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasRepresentativeSample()) return;
        RepresentativeSample rs = s.getRepresentativeSample();
        if (rs.getSamplesCount() == 0) return;
        sb.append("## Representative Decisions\n\n");
        sb.append("Sampling strategy : **")
                .append(rs.getSamplingStrategy())
                .append("**, requested sample size ")
                .append(rs.getSampleSize())
                .append(", selected ")
                .append(rs.getSamplesCount())
                .append(".\n\n");
        sb.append(
                "| chain_seq | Event hash | Timestamp (UTC) | Actor | Subject | Decision |"
                        + " Oversight |\n");
        sb.append("|---|---|---|---|---|---|---|\n");
        for (RepresentativeSample.SampleDecision d : rs.getSamplesList()) {
            sb.append("| ")
                    .append(d.getChainSeq())
                    .append(" | `")
                    .append(shortHex(d.getEventHash()))
                    .append("` | ")
                    .append(d.getTimestampIso())
                    .append(" | ")
                    .append(
                            RenderDecorations.actorDisplay(
                                    d.getActor().getId(),
                                    d.getActor().getVersion(),
                                    d.getActor().getType()))
                    .append(" | ")
                    .append(d.getSubject().getType())
                    .append(" / `")
                    .append(shortHexString(d.getSubject().getPseudonymizedId()))
                    .append("` | ")
                    .append(
                            RenderDecorations.decisionOptionOrDash(
                                    d.getDecision().getSelectedOption()))
                    .append(" (conf ")
                    .append(formatDouble(d.getDecision().getConfidence()))
                    .append(") | ");
            if (d.hasOversight()) {
                sb.append(d.getOversight().getAction())
                        .append(" by `")
                        .append(shortHexString(d.getOversight().getReviewerPseudonym()))
                        .append("`");
            } else {
                sb.append("—");
            }
            sb.append(" |\n");
        }
        sb.append("\n");
    }

    // ------------------------------------------------------------------
    // Section 6 — Framework Mapping
    // ------------------------------------------------------------------

    private static void renderFrameworkMapping(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasFrameworkMapping()) return;
        FrameworkMapping fm = s.getFrameworkMapping();
        sb.append("## Framework Mapping\n\n");
        if (fm.hasEuAiAct() && fm.getEuAiAct().getSubsectionsCoveredCount() > 0) {
            FrameworkMapping.Article12Mapping a12 = fm.getEuAiAct();
            sb.append("### Capability coverage\n\n");
            sb.append("| Subsection | Events |\n|---|---|\n");
            for (int i = 0; i < a12.getSubsectionsCoveredCount(); i++) {
                sb.append("| ")
                        .append(a12.getSubsectionsCovered(i))
                        .append(" | ")
                        .append(
                                i < a12.getEventsPerSubsectionCount()
                                        ? a12.getEventsPerSubsection(i)
                                        : 0)
                        .append(" |\n");
            }
            sb.append("\n");
        }
        if (fm.hasNistAiRmf() && fm.getNistAiRmf().getFunctionsCoveredCount() > 0) {
            sb.append("### NIST AI RMF\n\n");
            sb.append(String.join(", ", fm.getNistAiRmf().getFunctionsCoveredList()))
                    .append("\n\n");
        }
        if (fm.hasIso42001() && fm.getIso42001().getClausesCoveredCount() > 0) {
            sb.append("### ISO/IEC 42001\n\n");
            sb.append(String.join(", ", fm.getIso42001().getClausesCoveredList())).append("\n\n");
        }
        if (fm.hasIso24970() && fm.getIso24970().getClausesCoveredCount() > 0) {
            sb.append("### prEN ISO/IEC 24970\n\n");
            sb.append(String.join(", ", fm.getIso24970().getClausesCoveredList())).append("\n\n");
        }
    }

    // ------------------------------------------------------------------
    // Section 7 — Independent Verification
    // ------------------------------------------------------------------

    private static void renderIndependentVerification(StringBuilder sb, AiDecisionAuditReport s) {
        sb.append("## Independent Verification\n\n");
        // CARVETRACE.FORGEABILITY Phase U5 (2026-06-04) — close the under-claim flagged by
        // the FINAL_UI_AUDIT. Pre-U5 this block listed only canonical-hash + ECDSA + TSA
        // chain-head, and underselled the verifier. Post-U5 it names the two checks the
        // bundled WASM kit now runs : per-event chain-signature validation (Phase A.5)
        // and Article 14 oversight-binding verification (Piece 1).
        sb.append(
                "The contents of this report can be verified offline. The verifier checks :"
                        + " (1) the canonical SHA-256 hash of the report payload matches the value in"
                        + " the embedded Attestation ; (2) the ECDSA P-256 signature verifies under"
                        + " the supplied public key ; (3) every TSA anchor's chain-head value is"
                        + " consistent with the chain-root recomputation ; (4) every chain event's"
                        + " producer_signature authenticates against the producer public key (producer"
                        + " authentication) ; (5) every human-oversight event provably binds to an"
                        + " ai.inference event on the same chain (human-oversight binding"
                        + " verification).\n\n");
        sb.append("```\n$ carvetrace verify <report-file> --public-key <producer.pem>\n```\n\n");
        sb.append(
                "The bundled WASM verifier in every CarveTrace evidence bundle runs the SAME five"
                        + " checks in any modern browser (no upload, no server) — see"
                        + " `verification-kit/verify.html` inside the bundle, or"
                        + " https://verify.carvetrace.com for the live drag-and-drop UI.\n\n");
        sb.append(
                "Maven coordinates : `ma.aryamind:carvetrace-verify` (Apache 2.0, available"
                        + " from Maven Central).\n\n");
    }

    // ------------------------------------------------------------------
    // Embedded attestation (delimited block)
    // ------------------------------------------------------------------

    private static void renderEmbeddedAttestation(StringBuilder sb, AiDecisionAuditReport s) {
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(s.toByteArray());
        sb.append("## Cryptographic Attestation\n\n");
        sb.append("```\n").append(ATTESTATION_BEGIN).append("\n");
        sb.append(b64).append("\n");
        sb.append(ATTESTATION_END).append("\n```\n\n");
        sb.append("Verify offline with `carvetrace verify <file>`.\n");
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static String formatPercent(double v) {
        return String.format(java.util.Locale.ROOT, "%.2f", v);
    }

    private static String formatDouble(double v) {
        return String.format(java.util.Locale.ROOT, "%.4f", v);
    }

    private static String hex(ByteString b) {
        return HexFormat.of().formatHex(b.toByteArray());
    }

    private static String shortHex(ByteString b) {
        String full = hex(b);
        return full.length() > 16 ? full.substring(0, 16) + "…" : full;
    }

    private static String shortHexString(String s) {
        return s == null ? "" : (s.length() > 16 ? s.substring(0, 16) + "…" : s);
    }
}
