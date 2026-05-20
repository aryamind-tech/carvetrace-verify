/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.BiasMonitoringSummary;
import com.carvetrace.protocol.annex_iv.proto.DatasetReferenceSummary;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.annex_iv.proto.ModelRegistrationSummary;
import com.carvetrace.protocol.annex_iv.proto.TamperingObservation;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.TreeMap;

/**
 * Markdown renderer for a {@link RenderedAiDecisionAuditReport}. Same six sections as HTML but in
 * markdown tables, with the supplement bytes fenced between explicit delimiters so the verifier can
 * locate them without parsing arbitrary Markdown :
 *
 * <pre>
 *   [CARVETRACE-ANNEX-IV-ATTESTATION-BEGIN
 *   ...base64...
 *   CARVETRACE-ANNEX-IV-ATTESTATION-END]
 * </pre>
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
        AnnexIvAuditTrailSupplement s = rendered.supplement();
        StringBuilder sb = new StringBuilder(8192);
        sb.append("# AI Act Annex IV Audit Trail Supplement\n\n");

        String verdict = s.getAuditTrail().getIntegrityVerdict();
        sb.append("**Integrity verdict:** `")
                .append(verdict.isEmpty() ? "UNKNOWN" : verdict)
                .append("`\n\n");

        sb.append("## Cover\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Supplement ID | `").append(s.getSupplementId()).append("` |\n");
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
        sb.append("| Producer key fingerprint | `")
                .append(hex(s.getProducerKeyFingerprint()))
                .append("` |\n");
        if (!s.getSourceName().isEmpty()) {
            sb.append("| Source name | `").append(s.getSourceName()).append("` |\n");
        }
        sb.append("\n");

        // Section 1
        sb.append("## Section 1 — System Overview\n\n");
        sb.append("Models in period : ").append(s.getModelsInPeriodCount()).append("\n\n");
        if (s.getModelsInPeriodCount() > 0) {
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

        // Section 2
        sb.append("## Section 2 — Datasets Used\n\n");
        sb.append("Datasets in period : ").append(s.getDatasetsInPeriodCount()).append("\n\n");
        if (s.getDatasetsInPeriodCount() > 0) {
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

        // Section 3
        sb.append("## Section 3 — Risk Management\n\n");
        sb.append("Bias observations : ").append(s.getBiasObservationsCount()).append("\n\n");
        if (s.getBiasObservationsCount() > 0) {
            sb.append(
                    "| Model | Period (HLC) | Metrics | Within threshold |" + " Action taken |\n");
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

        // Section 4
        HumanOversightStatistics o = s.getOversightStats();
        sb.append("## Section 4 — Human Oversight\n\n");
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

        // Section 5
        AuditTrailIntegrity a = s.getAuditTrail();
        sb.append("## Section 5 — Audit Trail Integrity\n\n");
        sb.append("**Verdict:** `")
                .append(a.getIntegrityVerdict().isEmpty() ? "UNKNOWN" : a.getIntegrityVerdict())
                .append("`\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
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
            sb.append("| Provider | Anchor HLC | Chain head at anchor |\n|---|---|---|\n");
            for (TsaAnchor t : s.getTsaAnchorsList()) {
                sb.append("| ")
                        .append(t.getTsaProvider())
                        .append(" | ")
                        .append(t.getAnchorTimeHlc())
                        .append(" | `")
                        .append(shortHex(t.getChainHeadAtAnchor()))
                        .append("` |\n");
            }
            sb.append("\n");
        }

        // Section 6
        InferenceStatistics i = s.getInferenceStats();
        sb.append("## Section 6 — Inference Statistics\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Total inferences | ").append(i.getTotalInferences()).append(" |\n");
        sb.append("| Average confidence | ")
                .append(formatDouble(i.getAvgConfidenceScore()))
                .append(" |\n");
        sb.append("| Low confidence count | ").append(i.getLowConfidenceCount()).append(" |\n\n");
        if (!i.getInferencesByModelMap().isEmpty()) {
            sb.append("### Inferences by model\n\n");
            sb.append("| Model ID | Count |\n|---|---|\n");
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
            sb.append("### Decisions by outcome\n\n");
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

        // Embedded attestation block
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(s.toByteArray());
        sb.append("## Cryptographic Attestation\n\n");
        sb.append("```\n").append(ATTESTATION_BEGIN).append("\n");
        sb.append(b64).append("\n");
        sb.append(ATTESTATION_END).append("\n```\n\n");
        sb.append("Verify offline with `carvetrace verify <file>`.\n");
        return sb.toString();
    }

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
}
