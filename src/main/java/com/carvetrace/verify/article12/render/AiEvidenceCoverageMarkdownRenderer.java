/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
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

/**
 * Markdown renderer for the coverage shape. Same 8-section layout as {@link
 * AiEvidenceCoverageHtmlRenderer} in Markdown tables, with the report bytes fenced between explicit
 * delimiters so {@link RenderedAiEvidenceCoverageReportParser} can locate them without parsing
 * arbitrary Markdown.
 *
 * <p>Reproducibility : same {@link RenderedAiEvidenceCoverageReport} → byte-identical bytes.
 */
public final class AiEvidenceCoverageMarkdownRenderer {

    public static final String ATTESTATION_BEGIN =
            "[CARVETRACE-AI-EVIDENCE-COVERAGE-ATTESTATION-BEGIN";
    public static final String ATTESTATION_END = "CARVETRACE-AI-EVIDENCE-COVERAGE-ATTESTATION-END]";

    private AiEvidenceCoverageMarkdownRenderer() {}

    public static byte[] render(RenderedAiEvidenceCoverageReport rendered) {
        return renderText(rendered).getBytes(StandardCharsets.UTF_8);
    }

    public static String renderText(RenderedAiEvidenceCoverageReport rendered) {
        AiEvidenceCoverageReport r = rendered.report();
        StringBuilder sb = new StringBuilder(16384);
        // Layer 1 — executive view (verdict + plain-language meaning + value summary)
        renderHeader(sb, r);
        renderAtAGlance(sb, r);
        renderRiskCallout(sb, r);
        // Layer 2 — compliance / capability view (what was verified, in capability terms)
        sb.append("**LAYER 2 · WHAT WAS VERIFIED**\n\n");
        renderOperationalSummary(sb, r);
        renderRepresentativeDecisions(sb, r);
        renderFrameworkMapping(sb, r);
        // Layer 3 — technical view (cryptographic anchors + full hashes + temporal +
        // verification recipe)
        sb.append("**LAYER 3 · CRYPTOGRAPHIC EVIDENCE**\n\n");
        renderCryptographicIntegrity(sb, r);
        renderTemporalAttestationCoverage(sb, r);
        renderIndependentVerification(sb, r);
        renderEmbeddedAttestation(sb, r);
        return sb.toString();
    }

    private static void renderHeader(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("# AI Evidence Coverage Report");
        if (!r.getPrivacyMode().isEmpty()) {
            sb.append(" `[")
                    .append(r.getPrivacyMode().toUpperCase(java.util.Locale.ROOT))
                    .append("]`");
        }
        sb.append("\n\n");
        // CARVETRACE.LAW_INDEPENDENCE Phase D — verdict line carries a plain-language
        // explanation so the regulator opening the PDF reads what was proved, not a bare
        // ALLCAPS status enum.
        String overall = r.getOverallStatus().isEmpty() ? "UNKNOWN" : r.getOverallStatus();
        sb.append("> ")
                .append(verdictGlyph(overall))
                .append(" **")
                .append(overall)
                .append("** — ")
                .append(verdictNarrative(overall, r))
                .append("\n\n");
    }

    private static void renderAtAGlance(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("**LAYER 1 · EXECUTIVE**\n\n");
        sb.append("## At a glance\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Period (UTC) | ")
                .append(hlcToUtcOrDash(r.getPeriodFromHlc()))
                .append(" → ")
                .append(hlcToUtcOrDash(r.getPeriodToHlc()))
                .append(" |\n");
        long decisions = r.hasOperationalSummary() ? r.getOperationalSummary().getTotalEvents() : 0;
        sb.append("| Decisions in period | ").append(decisions).append(" |\n");
        sb.append("| Capabilities covered | ")
                .append(r.getArticlesCoveredCount())
                .append(" / ")
                .append(r.getArticlesTotalCount())
                .append(" |\n");
        if (r.hasOperationalSummary()) {
            sb.append("| Oversight coverage rate | ")
                    .append(
                            formatPercent(
                                    r.getOperationalSummary().getOversightCoverageRate() * 100.0))
                    .append(" % |\n");
        }
        sb.append("| Producer ID | `").append(r.getProducerId()).append("` |\n");
        sb.append("\n");
    }

    private static String verdictGlyph(String overall) {
        return switch (overall.toUpperCase(java.util.Locale.ROOT)) {
            case "COVERED", "VERIFIED" -> "✓";
            case "PARTIAL" -> "△";
            case "GAP", "FAILED" -> "✗";
            default -> "⌀";
        };
    }

    private static String verdictNarrative(String overall, AiEvidenceCoverageReport r) {
        int covered = r.getArticlesCoveredCount();
        int total = r.getArticlesTotalCount();
        return switch (overall.toUpperCase(java.util.Locale.ROOT)) {
            case "COVERED", "VERIFIED" ->
                    "every declared capability earned chain-resolved evidence ("
                            + covered
                            + " / "
                            + total
                            + " subsections covered).";
            case "PARTIAL" ->
                    covered
                            + " / "
                            + total
                            + " subsections covered ; remaining capabilities flagged gaps that"
                            + " need operator attention. See the Capability verdicts table below.";
            case "GAP", "FAILED" ->
                    "no declared capability earned chain-resolved evidence in this period."
                            + " Review the Capability verdicts table before relying on this"
                            + " report.";
            default -> "no verdict assigned by the producer ; check the report build pipeline.";
        };
    }

    private static void renderRiskCallout(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasOperationalSummary()) return;
        OperationalSummary os = r.getOperationalSummary();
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

    private static void renderCryptographicIntegrity(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("## Cryptographic Integrity Verification\n\n");
        // CARVETRACE.LAW_INDEPENDENCE Phase D — Layer 3 carries FULL hashes (no truncation)
        // alongside HLC + the matching UTC datetime derived at render time. The regulator who
        // wants to cross-check against raw/events.proto needs the full 32-byte hash here.
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Producer ID | `").append(r.getProducerId()).append("` |\n");
        sb.append("| Producer key fingerprint | `")
                .append(hex(r.getProducerKeyFingerprint()))
                .append("` |\n");
        if (r.hasAttestation()) {
            sb.append("| Canonical hash | `")
                    .append(hex(r.getAttestation().getCanonicalHash()))
                    .append("` |\n");
            sb.append("| Signature algorithm | `")
                    .append(r.getAttestation().getSignatureAlgorithm())
                    .append("` |\n");
        }
        sb.append("| Schema version | `").append(r.getSchemaVersion()).append("` |\n");
        sb.append("| Period from (HLC / UTC) | `")
                .append(r.getPeriodFromHlc())
                .append("` / ")
                .append(hlcToUtcOrDash(r.getPeriodFromHlc()))
                .append(" |\n");
        sb.append("| Period to (HLC / UTC) | `")
                .append(r.getPeriodToHlc())
                .append("` / ")
                .append(hlcToUtcOrDash(r.getPeriodToHlc()))
                .append(" |\n");
        sb.append("| Generated at (HLC / UTC) | `")
                .append(r.getGeneratedAtHlc())
                .append("` / ")
                .append(
                        r.getGeneratedAtUtc().isEmpty()
                                ? hlcToUtcOrDash(r.getGeneratedAtHlc())
                                : r.getGeneratedAtUtc())
                .append(" |\n");
        if (!r.getGeneratedByOperatorPseudonym().isEmpty()) {
            sb.append("| Generated by (operator pseudonym) | `")
                    .append(r.getGeneratedByOperatorPseudonym())
                    .append("` |\n");
        }
        sb.append("| TSA anchor count | ").append(r.getTsaAnchorsCount()).append(" |\n\n");
        if (r.getTsaAnchorsCount() > 0) {
            sb.append("| Provider | Anchor HLC | Chain head at anchor | Covers chain_seq |\n");
            sb.append("|---|---|---|---|\n");
            for (TsaAnchor t : r.getTsaAnchorsList()) {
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

    private static void renderTemporalAttestationCoverage(
            StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasTsaCoverage()) return;
        TsaCoverage tc = r.getTsaCoverage();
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

    private static void renderOperationalSummary(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("## Operational Summary\n\n");
        renderArticleVerdicts(sb, r);
        renderOperationalAggregates(sb, r);
    }

    private static void renderArticleVerdicts(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (r.getArticleVerdictsCount() == 0) return;
        sb.append("### Capability verdicts\n\n");
        sb.append("| Capability | Verdict | Mechanism | Events | Recommendation |\n");
        sb.append("|---|---|---|---|---|\n");
        for (ArticleVerdict v : r.getArticleVerdictsList()) {
            sb.append("| ")
                    .append(CapabilityLabels.capabilityLabelFor(v.getArticleReference()))
                    .append(" | `")
                    .append(v.getVerdict())
                    .append("` | ")
                    .append(v.getMechanism())
                    .append(" | ")
                    .append(v.getEventsCount())
                    .append(" | ")
                    .append(v.getRecommendation())
                    .append(" |\n");
        }
        sb.append("\n");
    }

    private static void renderOperationalAggregates(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasOperationalSummary()) return;
        OperationalSummary os = r.getOperationalSummary();
        sb.append("### Decision counts\n\n");
        sb.append("Total events : ").append(os.getTotalEvents()).append("\n\n");
        if (os.getCountsByEventTypeCount() > 0) {
            // Resolve hex schema_hash → human-readable label via the shared classifier at render
            // time. Signed proto unchanged ; pure presentation decoration. See HTML renderer for
            // the full rationale (same code shape).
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
                // Strip the model_version_hash hex fallback emitted by AiInferenceEventDecoder.
                String version = m.getModelVersion();
                String displayVersion = RenderDecorations.modelVersionOrDash(version);
                sb.append("| ")
                        .append(m.getModelId())
                        .append(" | ")
                        .append(displayVersion)
                        .append(" | ")
                        .append(m.getEventCount())
                        .append(" |\n");
            }
            sb.append("\n");
        }
        // Filter sentinel "undecoded_schema_hash=..." rows — these aren't decision outcomes.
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

    private static void renderRepresentativeDecisions(
            StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasRepresentativeSample()) return;
        RepresentativeSample rs = r.getRepresentativeSample();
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
                    .append(
                            RenderDecorations.subjectDisplay(
                                    d.getSubject().getType(), d.getSubject().getPseudonymizedId()))
                    .append(" | ")
                    .append(
                            RenderDecorations.decisionDisplay(
                                    d.getDecision().getSelectedOption(),
                                    d.getDecision().getConfidence()))
                    .append(" | ")
                    .append(
                            d.hasOversight()
                                    ? RenderDecorations.oversightDisplay(
                                            d.getOversight().getAction(),
                                            d.getOversight().getReviewerPseudonym(),
                                            d.getOversight().getTimestampIso())
                                    : "—")
                    .append(" |\n");
        }
        sb.append("\n");
    }

    private static void renderFrameworkMapping(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasFrameworkMapping()) return;
        FrameworkMapping fm = r.getFrameworkMapping();
        sb.append("## Framework Mapping\n\n");
        if (fm.hasEuAiAct() && fm.getEuAiAct().getSubsectionsCoveredCount() > 0) {
            FrameworkMapping.Article12Mapping a12 = fm.getEuAiAct();
            sb.append("### Capability coverage\n\n");
            sb.append("| Capability | Events |\n|---|---|\n");
            for (int i = 0; i < a12.getSubsectionsCoveredCount(); i++) {
                sb.append("| ")
                        .append(CapabilityLabels.capabilityLabelFor(a12.getSubsectionsCovered(i)))
                        .append(" | ")
                        .append(
                                i < a12.getEventsPerSubsectionCount()
                                        ? a12.getEventsPerSubsection(i)
                                        : 0)
                        .append(" |\n");
            }
            sb.append("\n");
        }
        // EU AI Act Article 14 (human oversight) — binding-gated coverage (Piece 3).
        // Each subsection's claim is backed by 32-byte oversight event hashes the
        // prospect can spot-check via the existing WASM verify_oversight_binding.
        if (fm.hasArticle14()
                && (fm.getArticle14().getSubsectionsCoveredCount() > 0
                        || fm.getArticle14().getUnboundOversightCount() > 0)) {
            FrameworkMapping.Article14Mapping a14 = fm.getArticle14();
            sb.append("### Human-oversight verified (in-depth)\n\n");
            sb.append(
                    "Each subsection's claim is backed by the listed oversight event"
                            + " hashes ; run `verify_oversight_binding` on the bundle's"
                            + " `raw/events.proto` to spot-check any claim — checkable,"
                            + " not asserted.\n\n");
            if (a14.getSubsectionsCoveredCount() > 0) {
                sb.append("| Subsection | Bound events | Oversight event hashes (truncated) |\n");
                sb.append("|---|---|---|\n");
                for (int i = 0; i < a14.getSubsectionsCoveredCount(); i++) {
                    sb.append("| ")
                            .append(a14.getSubsectionsCovered(i))
                            .append(" | ")
                            .append(
                                    i < a14.getEventsPerSubsectionCount()
                                            ? a14.getEventsPerSubsection(i)
                                            : 0)
                            .append(" | ");
                    if (i < a14.getPerSubsectionEvidenceCount()) {
                        FrameworkMapping.Article14Mapping.SubsectionEvidence ev =
                                a14.getPerSubsectionEvidence(i);
                        for (int j = 0; j < ev.getOversightEventHashesCount(); j++) {
                            if (j > 0) sb.append(", ");
                            sb.append("`")
                                    .append(
                                            toHexPrefix(
                                                    ev.getOversightEventHashes(j).toByteArray(), 8))
                                    .append("`");
                        }
                    }
                    sb.append(" |\n");
                }
                sb.append("\n");
            }
            if (a14.getUnboundOversightCount() > 0) {
                sb.append("**")
                        .append(a14.getUnboundOversightCount())
                        .append(
                                "** oversight event(s) on this chain are UNBOUND (empty /"
                                        + " dangling / wrong-type referent) and are reported as"
                                        + " gaps, not coverage. Presence of an oversight event"
                                        + " alone is necessary but not sufficient for"
                                        + " human-oversight coverage.\n\n");
            }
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

    private static void renderIndependentVerification(
            StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("## Independent Verification\n\n");
        sb.append(
                "The contents of this report can be verified offline. The verifier checks :"
                        + " (1) the canonical SHA-256 hash of the report payload matches the value in"
                        + " the embedded Attestation ; (2) the ECDSA P-256 signature verifies under the"
                        + " supplied public key ; (3) every TSA anchor's chain-head value is consistent"
                        + " with the chain-root recomputation ; (4) every human-oversight event hash"
                        + " listed under Framework Mapping is independently re-derivable as bound to an"
                        + " ai.inference event via the WASM `verify_oversight_binding` entry point on"
                        + " the bundle's `raw/events.proto` — human-oversight coverage is checkable,"
                        + " not asserted.\n\n");
        sb.append("```\n$ carvetrace verify <report-file> --public-key <producer.pem>\n```\n\n");
        sb.append(
                "Maven coordinates : `ma.aryamind:carvetrace-verify` (Apache 2.0, available"
                        + " from Maven Central).\n\n");
    }

    private static void renderEmbeddedAttestation(StringBuilder sb, AiEvidenceCoverageReport r) {
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(r.toByteArray());
        sb.append("## Cryptographic Attestation\n\n");
        sb.append("```\n").append(ATTESTATION_BEGIN).append("\n");
        sb.append(b64).append("\n");
        sb.append(ATTESTATION_END).append("\n```\n\n");
        sb.append("Verify offline with `carvetrace verify <file>`.\n");
    }

    // Helpers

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

    private static String toHexPrefix(byte[] bytes, int prefixBytes) {
        int n = Math.min(prefixBytes, bytes.length);
        StringBuilder sb = new StringBuilder(2 * n + 1);
        for (int i = 0; i < n; i++) sb.append(String.format("%02x", bytes[i] & 0xff));
        if (bytes.length > n) sb.append("…");
        return sb.toString();
    }

    /**
     * Convert HLC (millis-since-epoch in CarveTrace's encoding) to an ISO-8601 UTC string for Layer
     * 1 + Layer 3 display. Returns "—" for non-positive HLCs (unset / sentinel).
     */
    private static String hlcToUtcOrDash(long hlc) {
        if (hlc <= 0L) return "—";
        return java.time.format.DateTimeFormatter.ISO_INSTANT.format(
                java.time.Instant.ofEpochMilli(hlc));
    }
}
