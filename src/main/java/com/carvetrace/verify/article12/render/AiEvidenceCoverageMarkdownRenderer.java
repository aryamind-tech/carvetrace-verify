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
        // Layer 2 — compliance / capability view. CARVETRACE.LAW_INDEPENDENCE Phase D3 — the
        // per-decision dossier LEADS Layer 2 (our differentiator) ; the capability summary
        // demotes to a compact roll-up after it.
        sb.append("**LAYER 2 · WHAT WAS VERIFIED**\n\n");
        renderRepresentativeDecisions(sb, r);
        renderCapabilitySummary(sb, r);
        renderOperationalAggregates(sb, r);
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
        // CARVETRACE.LAW_INDEPENDENCE Phase D2 — value sentence (the differentiator headline).
        sb.append("> _Every AI decision below carries cryptographic proof of which human")
                .append(" reviewed it — re-verifiable by anyone holding the producer's public")
                .append(" key, without trusting CarveTrace._\n\n");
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
        String gapList = gapCapabilityList(r);
        return switch (overall.toUpperCase(java.util.Locale.ROOT)) {
            case "COVERED", "VERIFIED" ->
                    "all " + total + " declared capabilities earned chain-resolved evidence.";
            case "PARTIAL" ->
                    covered
                            + " of "
                            + total
                            + " capabilities proven ; "
                            + (total - covered)
                            + " gap"
                            + ((total - covered) == 1 ? "" : "s")
                            + (gapList.isEmpty() ? "." : ": " + gapList + ".");
            case "GAP", "FAILED" ->
                    "no declared capability earned chain-resolved evidence on this chain"
                            + (total == 0
                                    ? "."
                                    : (gapList.isEmpty()
                                            ? "."
                                            : " ; all " + total + " gaps: " + gapList + "."));
            default -> "no verdict assigned by the producer ; check the report build pipeline.";
        };
    }

    private static String gapCapabilityList(AiEvidenceCoverageReport r) {
        java.util.List<String> gaps = new java.util.ArrayList<>();
        for (ArticleVerdict v : r.getArticleVerdictsList()) {
            if ("COVERED".equals(v.getVerdict())) continue;
            gaps.add(CapabilityLabels.capabilityLabelFor(v.getArticleReference()));
        }
        return String.join(", ", gaps);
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

    /**
     * Phase D3 — compact capability summary (3-col) demoted to support the per-decision dossier
     * above. Mechanism + Recommendation move to a "Per-capability detail" subsection BELOW so they
     * stay accessible without competing with the dossier headline.
     */
    private static void renderCapabilitySummary(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (r.getArticleVerdictsCount() == 0) return;
        sb.append("## Capability summary\n\n");
        sb.append("| Capability | Verdict | Events |\n|---|---|---|\n");
        for (ArticleVerdict v : r.getArticleVerdictsList()) {
            sb.append("| ")
                    .append(CapabilityLabels.capabilityLabelFor(v.getArticleReference()))
                    .append(" | `")
                    .append(v.getVerdict())
                    .append("` | ")
                    .append(v.getEventsCount())
                    .append(" |\n");
        }
        sb.append("\n");
        boolean anyDetail =
                r.getArticleVerdictsList().stream()
                        .anyMatch(
                                v ->
                                        (v.getMechanism() != null && !v.getMechanism().isEmpty())
                                                || (v.getRecommendation() != null
                                                        && !v.getRecommendation().isEmpty()));
        if (anyDetail) {
            sb.append("### Per-capability detail\n\n");
            sb.append("| Capability | Mechanism | Recommendation |\n|---|---|---|\n");
            for (ArticleVerdict v : r.getArticleVerdictsList()) {
                sb.append("| ")
                        .append(CapabilityLabels.capabilityLabelFor(v.getArticleReference()))
                        .append(" | ")
                        .append(v.getMechanism())
                        .append(" | ")
                        .append(v.getRecommendation())
                        .append(" |\n");
            }
            sb.append("\n");
        }
    }

    private static void renderOperationalAggregates(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasOperationalSummary()) return;
        OperationalSummary os = r.getOperationalSummary();
        sb.append("## Operational summary\n\n");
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
        sb.append("## Decisions reviewed\n\n");

        int exceptions = 0;
        int gaps = 0;
        int routine = 0;
        int oversightStandalone = 0;
        int skipped = 0;
        for (RepresentativeSample.SampleDecision d : rs.getSamplesList()) {
            DossierShape shape = classifyDossier(d);
            switch (shape) {
                case EXCEPTION_OVERRIDE_OR_ESCALATE -> exceptions++;
                case GAP_NO_OVERSIGHT -> gaps++;
                case ROUTINE_APPROVAL -> routine++;
                case OVERSIGHT_STANDALONE -> oversightStandalone++;
                case NOT_A_DECISION -> skipped++;
            }
        }
        sb.append("Sampling strategy : **")
                .append(rs.getSamplingStrategy())
                .append("** — showing ");
        if (exceptions > 0 || gaps > 0) {
            sb.append("**all ")
                    .append(exceptions)
                    .append(" override/escalate and ")
                    .append(gaps)
                    .append(" gap")
                    .append(gaps == 1 ? "" : "s")
                    .append("** + ");
        }
        sb.append(routine).append(" of ").append(rs.getSampleSize()).append(" routine approvals");
        if (oversightStandalone > 0) {
            sb.append(" + ")
                    .append(oversightStandalone)
                    .append(" standalone review")
                    .append(oversightStandalone == 1 ? "" : "s");
        }
        sb.append(" (failures are NEVER sampled out");
        if (skipped > 0) {
            sb.append(" ; ")
                    .append(skipped)
                    .append(" infrastructure event")
                    .append(skipped == 1 ? "" : "s")
                    .append(" present in the chain are reported in the operational summary above");
        }
        sb.append(").\n\n");

        if (exceptions + gaps + routine + oversightStandalone == 0) {
            sb.append("_No AI decisions sampled in this period — the chain contains only")
                    .append(" infrastructure events. See the operational summary above for")
                    .append(" the activity that DID occur._\n\n");
        }

        for (RepresentativeSample.SampleDecision d : rs.getSamplesList()) {
            DossierShape shape = classifyDossier(d);
            if (shape == DossierShape.NOT_A_DECISION) continue;
            renderDossierBlock(sb, d, shape);
        }
    }

    /** Dossier shape — kept in lockstep with the HTML renderer's classifier. */
    private enum DossierShape {
        EXCEPTION_OVERRIDE_OR_ESCALATE,
        GAP_NO_OVERSIGHT,
        ROUTINE_APPROVAL,
        OVERSIGHT_STANDALONE,
        NOT_A_DECISION
    }

    private static DossierShape classifyDossier(RepresentativeSample.SampleDecision d) {
        String et =
                d.getEventType() == null ? "" : d.getEventType().toLowerCase(java.util.Locale.ROOT);
        boolean isInference = "ai.inference".equals(et);
        boolean isOversightEvent =
                "ai.oversight".equals(et)
                        || "human".equalsIgnoreCase(d.getActor().getType())
                        || "ai.oversight".equalsIgnoreCase(d.getDecision().getLabel());
        if (isOversightEvent && !isInference) return DossierShape.OVERSIGHT_STANDALONE;
        if (!isInference) return DossierShape.NOT_A_DECISION;
        if (!d.hasOversight()) return DossierShape.GAP_NO_OVERSIGHT;
        String action =
                d.getOversight().getAction() == null
                        ? ""
                        : d.getOversight().getAction().toLowerCase(java.util.Locale.ROOT);
        if (action.equals("override") || action.equals("escalate")) {
            return DossierShape.EXCEPTION_OVERRIDE_OR_ESCALATE;
        }
        return DossierShape.ROUTINE_APPROVAL;
    }

    private static void renderDossierBlock(
            StringBuilder sb, RepresentativeSample.SampleDecision d, DossierShape shape) {
        String ribbonLabel =
                switch (shape) {
                    case EXCEPTION_OVERRIDE_OR_ESCALATE ->
                            "OVERRIDE REVIEWED · cryptographically bound";
                    case ROUTINE_APPROVAL -> "APPROVED · cryptographically bound";
                    case GAP_NO_OVERSIGHT -> "GAP · no human oversight bound";
                    case OVERSIGHT_STANDALONE -> "REVIEW · bound to inference outside sample";
                    case NOT_A_DECISION ->
                            throw new IllegalStateException(
                                    "NOT_A_DECISION rows MUST be filtered before reaching the"
                                            + " block renderer");
                };
        sb.append("---\n\n");
        sb.append("**#")
                .append(d.getChainSeq())
                .append("** · `")
                .append(d.getTimestampIso())
                .append("` · event `")
                .append(shortHex(d.getEventHash()))
                .append("`\n\n");
        sb.append("> **").append(ribbonLabel).append("**\n\n");
        sb.append("**AI decision** ");
        sb.append(
                RenderDecorations.actorDisplay(
                        d.getActor().getId(), d.getActor().getVersion(), d.getActor().getType()));
        String subjectDisplay =
                RenderDecorations.subjectDisplay(
                        d.getSubject().getType(), d.getSubject().getPseudonymizedId());
        // subjectDisplay already includes the type ; no need for an extra "subject " prefix.
        sb.append(" · ").append(subjectDisplay);
        sb.append(" · ")
                .append(
                        RenderDecorations.decisionDisplay(
                                d.getDecision().getSelectedOption(),
                                d.getDecision().getConfidence()))
                .append("\n\n");
        // Phase A — InferTrust-parity chips (only when the signed payload field is populated).
        renderParityChip(sb, "model", d.getReferences().getModelArtifactHash());
        renderParityChip(sb, "input", d.getReferences().getDatasetHash());
        renderParityChip(sb, "policy", d.getReferences().getPolicyVersion());
        sb.append("**Human oversight** ");
        switch (shape) {
            case GAP_NO_OVERSIGHT ->
                    sb.append(
                            "No oversight event references this decision on the chain."
                                    + " Re-derive via `verify_oversight_binding` against"
                                    + " the bundle's `raw/events.proto` to confirm.\n\n");
            case OVERSIGHT_STANDALONE ->
                    sb.append(
                            "Standalone oversight event — the bound inference is outside"
                                    + " the sampled window. The event hash above is"
                                    + " re-verifiable against the producer's chain"
                                    + " regardless.\n\n");
            default -> {
                if (d.hasOversight()) {
                    String action = d.getOversight().getAction();
                    sb.append("**")
                            .append(
                                    action == null || action.isEmpty()
                                            ? "—"
                                            : action.toUpperCase(java.util.Locale.ROOT))
                            .append("** by reviewer `")
                            .append(shortHexString(d.getOversight().getReviewerPseudonym()))
                            .append("`");
                    String ts = d.getOversight().getTimestampIso();
                    if (ts != null && !ts.isEmpty()) {
                        sb.append(" at ").append(ts);
                    }
                    sb.append("\n\n");
                    String rationale = d.getOversight().getRationale();
                    if (rationale != null && !rationale.isEmpty()) {
                        sb.append("> _").append(truncate(rationale, 200)).append("_\n\n");
                    }
                }
            }
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }

    /** Render a parity-hash chip when the signed payload field is populated ; no-op otherwise. */
    private static void renderParityChip(StringBuilder sb, String label, String hashHex) {
        if (hashHex == null || hashHex.isEmpty()) return;
        String shortHex = hashHex.length() > 16 ? hashHex.substring(0, 16) + "…" : hashHex;
        sb.append("· `").append(label).append("` `").append(shortHex).append("`  \n");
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
