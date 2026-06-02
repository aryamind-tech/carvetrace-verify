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
 * HTML renderer for a {@link RenderedAiDecisionAuditReport}. Mirrors {@code HtmlReportRenderer} +
 * {@code TamperReportHtmlRenderer} : self-contained XHTML with the supplement bytes embedded as
 * base64 in a non-rendered {@code <script
 * type="application/x-carvetrace-annex-iv-attestation+json">} tag.
 *
 * <p><b>CARVETRACE.V04.RICH_REPORTS Phase 4a layout</b> (operator decision Q4 = REWRITE) — the
 * renderer now follows the prompt's 8-section layout :
 *
 * <ol>
 *   <li>Header (report type, period, customer, privacy-mode badge)
 *   <li>Cryptographic Integrity Verification (chain root, signature, TSA anchors)
 *   <li>Temporal Attestation Coverage (TsaCoverage when present)
 *   <li>Operational Summary (existing annex-IV sections fold here as sub-sections + new
 *       OperationalSummary fields when present)
 *   <li>Representative Decisions (RepresentativeSample when present)
 *   <li>Framework Mapping (FrameworkMapping when present)
 *   <li>Independent Verification (carvetrace verify command + Maven coords)
 *   <li>Footer (producer fingerprint, canonical hash)
 * </ol>
 *
 * <p><b>Risk callout (Q5)</b> : when {@code operational_summary.risk_indicators} is non-empty, a
 * top-of-page red callout renders ABOVE the Operational Summary so risk cannot be hidden by
 * sampling choice. Anti-pattern "sampling that hides risk" explicitly avoided.
 *
 * <p>Reproducibility : same {@link RenderedAiDecisionAuditReport} → byte-identical bytes.
 */
public final class AiDecisionAuditHtmlRenderer {

    /** MIME-style discriminator for the embedded supplement tag / PDF attachment. */
    public static final String MIME_TYPE = "application/x-carvetrace-annex-iv-attestation+json";

    /** Name of the embedded file inside PDF outputs. */
    public static final String PDF_ATTACHMENT_NAME = "carvetrace-annex-iv-attestation.proto";

    private AiDecisionAuditHtmlRenderer() {}

    public static byte[] render(RenderedAiDecisionAuditReport rendered) {
        return renderXhtml(rendered).getBytes(StandardCharsets.UTF_8);
    }

    /** Exposed so {@link AiDecisionAuditPdfRenderer} can reuse the XHTML body. */
    public static String renderXhtml(RenderedAiDecisionAuditReport rendered) {
        AiDecisionAuditReport s = rendered.supplement();
        String body = renderBody(s);
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(s.toByteArray());
        StringBuilder sb = new StringBuilder(16384);
        sb.append("<!DOCTYPE html>\n");
        sb.append("<html lang=\"en\" xmlns=\"http://www.w3.org/1999/xhtml\">\n");
        sb.append("<head>\n");
        sb.append("<meta charset=\"utf-8\"/>\n");
        sb.append("<title>AI Decision Audit Report</title>\n");
        sb.append("<style>\n").append(css()).append("</style>\n");
        sb.append("<script type=\"")
                .append(MIME_TYPE)
                .append("\" id=\"carvetrace-annex-iv-attestation\">\n");
        sb.append(b64);
        sb.append("\n</script>\n");
        sb.append("</head>\n");
        sb.append("<body>\n<main class=\"carve-report\">\n");
        sb.append(body);
        sb.append("</main>\n</body>\n</html>\n");
        return sb.toString();
    }

    /**
     * Render the human-readable XHTML body (without the wrapping {@code <html>/<head>/<body>}
     * scaffolding and without the embedded attestation tag). Shared with {@link
     * AiDecisionAuditPdfRenderer} so HTML + PDF stay in lock-step.
     */
    public static String renderBody(AiDecisionAuditReport s) {
        StringBuilder sb = new StringBuilder(16384);
        renderHeader(sb, s);
        renderRiskCallout(sb, s); // Q5 — above Operational Summary when non-empty.
        renderCryptographicIntegrity(sb, s);
        renderTemporalAttestationCoverage(sb, s);
        renderOperationalSummary(sb, s);
        renderRepresentativeDecisions(sb, s);
        renderFrameworkMapping(sb, s);
        renderIndependentVerification(sb, s);
        renderFooter(sb, s);
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // CSS
    // ------------------------------------------------------------------

    private static String css() {
        return "html, body { margin: 0; padding: 0; background: #ffffff; color: #1a1a1a; }\n"
                + "body { font-family: 'Georgia', serif; font-size: 11pt; line-height: 1.45; }\n"
                + "main.carve-report { max-width: 720px; margin: 0 auto; padding: 24pt; }\n"
                + "h1 { font-size: 18pt; margin: 0 0 4pt 0; font-weight: normal; }\n"
                + "h2 { font-size: 13pt; margin: 18pt 0 6pt 0; font-weight: bold;"
                + " border-bottom: 1px solid #1a1a1a; padding-bottom: 2pt; }\n"
                + "h3 { font-size: 11pt; margin: 12pt 0 4pt 0; font-weight: bold; }\n"
                + ".verdict { padding: 8pt 12pt; border: 2px solid #1a1a1a; margin: 8pt 0;"
                + " font-size: 12pt; font-weight: bold; }\n"
                + ".verdict.verified { border-color: #1e7c34; color: #1e7c34; }\n"
                + ".verdict.tampering { border-color: #c5221f; color: #c5221f; }\n"
                + ".privacy-badge { display: inline-block; padding: 3pt 8pt;"
                + " border: 1px solid #555; border-radius: 2pt; font-size: 9pt;"
                + " font-weight: bold; text-transform: uppercase; margin-left: 8pt; }\n"
                + ".privacy-badge.internal { border-color: #555; background: #f3f3f3; }\n"
                + ".privacy-badge.auditor { border-color: #1f6abf; color: #1f6abf;"
                + " background: #eaf3fb; }\n"
                + ".privacy-badge.regulator { border-color: #7c3aed; color: #7c3aed;"
                + " background: #f1ebfb; }\n"
                + ".privacy-badge.public { border-color: #1e7c34; color: #1e7c34;"
                + " background: #eaf6ed; }\n"
                + ".alert { padding: 8pt 12pt; border: 2px solid #c5221f; color: #c5221f;"
                + " margin: 8pt 0; font-size: 11pt; font-weight: bold; }\n"
                + ".risk-callout { padding: 12pt; border: 3px solid #c5221f;"
                + " background: #fdecec; color: #6e0c0a; margin: 12pt 0; font-size: 11pt; }\n"
                + ".risk-callout h2 { color: #c5221f; border-bottom: 1px solid #c5221f;"
                + " margin-top: 0; }\n"
                + ".risk-callout .risk-item { margin: 4pt 0; }\n"
                + "table { border-collapse: collapse; width: 100%; margin: 8pt 0;"
                + " font-family: 'Menlo', 'Consolas', monospace; font-size: 10pt; }\n"
                + "td, th { padding: 4pt 8pt; border: 1px solid #c0c0c0; text-align: left;"
                + " vertical-align: top; }\n"
                + "th { background: #f3f3f3; font-weight: bold; }\n"
                + ".hash { font-family: 'Menlo', 'Consolas', monospace; font-size: 9pt;"
                + " word-break: break-all; }\n"
                + ".verify-block { padding: 8pt 12pt; border: 1px solid #1a1a1a;"
                + " background: #f8f8f8; font-family: 'Menlo', 'Consolas', monospace;"
                + " font-size: 9pt; margin: 6pt 0; white-space: pre-wrap; }\n";
    }

    // ------------------------------------------------------------------
    // Section 1 — Header
    // ------------------------------------------------------------------

    private static void renderHeader(StringBuilder sb, AiDecisionAuditReport s) {
        sb.append("<h1>AI Decision Audit Report");
        if (!s.getPrivacyMode().isEmpty()) {
            String mode = s.getPrivacyMode();
            String cls = privacyBadgeClass(mode);
            sb.append("<span class=\"privacy-badge ")
                    .append(cls)
                    .append("\">")
                    .append(escape(mode))
                    .append("</span>");
        }
        sb.append("</h1>\n");

        String verdict = s.getAuditTrail().getIntegrityVerdict();
        String css = "VERIFIED".equalsIgnoreCase(verdict) ? "verified" : "tampering";
        sb.append("<div class=\"verdict ")
                .append(css)
                .append("\">Integrity verdict : ")
                .append(escape(verdict.isEmpty() ? "UNKNOWN" : verdict))
                .append("</div>\n");

        sb.append("<table>\n");
        sb.append("<tr><th>Report ID</th><td>")
                .append(escape(s.getSupplementId()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Schema version</th><td>")
                .append(escape(s.getSchemaVersion()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Period (HLC)</th><td>")
                .append(s.getPeriodFromHlc())
                .append(" → ")
                .append(s.getPeriodToHlc())
                .append("</td></tr>\n");
        if (!s.getPeriodFromUtc().isEmpty() || !s.getPeriodToUtc().isEmpty()) {
            sb.append("<tr><th>Period (UTC)</th><td>")
                    .append(escape(s.getPeriodFromUtc()))
                    .append(" → ")
                    .append(escape(s.getPeriodToUtc()))
                    .append("</td></tr>\n");
        }
        sb.append("<tr><th>Generated at HLC</th><td>")
                .append(s.getGeneratedAtHlc())
                .append("</td></tr>\n");
        if (!s.getGeneratedAtUtc().isEmpty()) {
            sb.append("<tr><th>Generated at UTC</th><td>")
                    .append(escape(s.getGeneratedAtUtc()))
                    .append("</td></tr>\n");
        }
        sb.append("<tr><th>Producer ID</th><td>")
                .append(escape(s.getProducerId()))
                .append("</td></tr>\n");
        if (!s.getProducerDisplayName().isEmpty()) {
            sb.append("<tr><th>Display name</th><td>")
                    .append(escape(s.getProducerDisplayName()))
                    .append("</td></tr>\n");
        }
        if (!s.getOperatorOrgId().isEmpty()) {
            sb.append("<tr><th>Operator org</th><td>")
                    .append(escape(s.getOperatorOrgId()))
                    .append("</td></tr>\n");
        }
        if (s.getProducerShardId() != 0) {
            sb.append("<tr><th>Shard ID</th><td>")
                    .append(s.getProducerShardId())
                    .append("</td></tr>\n");
        }
        if (!s.getSourceName().isEmpty()) {
            sb.append("<tr><th>Source name</th><td>")
                    .append(escape(s.getSourceName()))
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static String privacyBadgeClass(String mode) {
        return switch (mode) {
            case "internal", "auditor", "regulator", "public" -> mode;
            default -> "internal";
        };
    }

    // ------------------------------------------------------------------
    // Risk callout (Q5) — top-of-page above Operational Summary
    // ------------------------------------------------------------------

    private static void renderRiskCallout(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasOperationalSummary()) return;
        OperationalSummary os = s.getOperationalSummary();
        if (os.getRiskIndicatorsCount() == 0) return;
        sb.append("<div class=\"risk-callout\">\n");
        sb.append("<h2>⚠ Risk indicators surfaced</h2>\n");
        sb.append(
                "<p>The following risk indicators were detected during this period."
                        + " They are surfaced PROMINENTLY regardless of which decisions ended up in"
                        + " the representative sample.</p>\n");
        for (OperationalSummary.RiskIndicator ri : os.getRiskIndicatorsList()) {
            sb.append("<div class=\"risk-item\"><strong>")
                    .append(escape(ri.getIndicatorType()))
                    .append("</strong> : ")
                    .append(ri.getCount())
                    .append(" occurrences");
            if (ri.getSampleEventHashesCount() > 0) {
                sb.append(" — sample event hashes :");
                for (ByteString h : ri.getSampleEventHashesList()) {
                    sb.append(" <code class=\"hash\">").append(shortHex(h)).append("</code>");
                }
            }
            sb.append("</div>\n");
        }
        sb.append("</div>\n");
    }

    // ------------------------------------------------------------------
    // Section 2 — Cryptographic Integrity Verification
    // ------------------------------------------------------------------

    private static void renderCryptographicIntegrity(StringBuilder sb, AiDecisionAuditReport s) {
        AuditTrailIntegrity a = s.getAuditTrail();
        sb.append("<h2>Cryptographic Integrity Verification</h2>\n");
        sb.append("<table>\n");
        sb.append("<tr><th>Producer key fingerprint</th><td class=\"hash\">")
                .append(hex(s.getProducerKeyFingerprint()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Range Merkle root</th><td class=\"hash\">")
                .append(shortHex(a.getRangeMerkleRoot()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Chain range (seq)</th><td>")
                .append(a.getRangeFirstSeq())
                .append(" → ")
                .append(a.getRangeLastSeq())
                .append("</td></tr>\n");
        sb.append("<tr><th>Pre-range chain head</th><td class=\"hash\">")
                .append(shortHex(a.getPreRangeChainHead()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Post-range chain head</th><td class=\"hash\">")
                .append(shortHex(a.getPostRangeChainHead()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Chain root at generation</th><td class=\"hash\">")
                .append(shortHex(a.getChainRootAtGeneration()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Total events in period</th><td>")
                .append(a.getTotalEventsInPeriod())
                .append("</td></tr>\n");
        sb.append("<tr><th>TSA anchor count</th><td>")
                .append(s.getTsaAnchorsCount())
                .append("</td></tr>\n");
        sb.append("</table>\n");

        if (s.getTsaAnchorsCount() > 0) {
            sb.append("<h3>TSA anchors</h3>\n<table>\n");
            sb.append(
                    "<tr><th>Provider</th><th>Anchor HLC</th><th>Chain head at anchor</th>"
                            + "<th>Covers chain_seq</th></tr>\n");
            for (TsaAnchor t : s.getTsaAnchorsList()) {
                sb.append("<tr><td>")
                        .append(escape(t.getTsaProvider()))
                        .append("</td><td>")
                        .append(t.getAnchorTimeHlc())
                        .append("</td><td class=\"hash\">")
                        .append(shortHex(t.getChainHeadAtAnchor()))
                        .append("</td><td>")
                        .append(t.getCoversChainSeqFrom())
                        .append(" → ")
                        .append(t.getCoversChainSeqTo())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
    }

    // ------------------------------------------------------------------
    // Section 3 — Temporal Attestation Coverage (Layer 1.5)
    // ------------------------------------------------------------------

    private static void renderTemporalAttestationCoverage(
            StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasTsaCoverage()) return;
        TsaCoverage tc = s.getTsaCoverage();
        sb.append("<h2>Temporal Attestation Coverage</h2>\n");
        sb.append("<table>\n");
        sb.append("<tr><th>Anchor count</th><td>")
                .append(tc.getAnchorCount())
                .append("</td></tr>\n");
        sb.append("<tr><th>Cadence declared</th><td>")
                .append(escape(tc.getCadence()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Coverage fraction</th><td>")
                .append(formatPercent(tc.getCoverageFraction() * 100.0))
                .append(" %</td></tr>\n");
        sb.append("<tr><th>Max event → first anchor gap</th><td>")
                .append(tc.getMaxEventToFirstAnchorGapMillis())
                .append(" ms</td></tr>\n");
        sb.append("<tr><th>Safety-net re-anchor triggered</th><td>")
                .append(tc.getReAnchorTriggered() ? "✓" : "✗")
                .append("</td></tr>\n");
        sb.append("</table>\n");
    }

    // ------------------------------------------------------------------
    // Section 4 — Operational Summary (Layer 2)
    // ------------------------------------------------------------------

    private static void renderOperationalSummary(StringBuilder sb, AiDecisionAuditReport s) {
        sb.append("<h2>Operational Summary</h2>\n");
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
        sb.append("<h3>Decision counts</h3>\n");
        sb.append("<p>Total events : ").append(os.getTotalEvents()).append("</p>\n");
        if (os.getCountsByEventTypeCount() > 0) {
            // B1 — classifier-resolve hex schema_hash → human label at render time. See
            // {@link RenderDecorations} for the shared chantier-Y' decoration helpers.
            sb.append("<table>\n<tr><th>Event type</th><th>Count</th></tr>\n");
            for (OperationalSummary.EventTypeCount c : os.getCountsByEventTypeList()) {
                String label = RenderDecorations.eventTypeLabel(c.getEventType());
                boolean isHex = label.equals(c.getEventType());
                sb.append("<tr><td")
                        .append(isHex ? " class=\"hash\"" : "")
                        .append(">")
                        .append(escape(isHex ? shortHexString(c.getEventType()) : label))
                        .append("</td><td>")
                        .append(c.getCount())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        if (os.getModelDistributionCount() > 0) {
            sb.append("<h3>Decision-emitting model distribution (decoded sample)</h3>\n");
            sb.append("<table>\n<tr><th>Model</th><th>Version</th><th>Count</th></tr>\n");
            for (OperationalSummary.ModelDistribution m : os.getModelDistributionList()) {
                sb.append("<tr><td>")
                        .append(escape(m.getModelId()))
                        .append("</td><td>")
                        .append(escape(RenderDecorations.modelVersionOrDash(m.getModelVersion())))
                        .append("</td><td>")
                        .append(m.getEventCount())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        // A2 — filter undecoded_schema_hash=... sentinel rows ; section omitted if all sentinels.
        java.util.List<OperationalSummary.DecisionOutcomeDistribution> outcomeRows =
                os.getOutcomeDistributionList().stream()
                        .filter(d -> !RenderDecorations.isUndecodedSentinel(d.getOutcome()))
                        .toList();
        if (!outcomeRows.isEmpty()) {
            sb.append("<h3>Decision outcome distribution (decoded sample)</h3>\n");
            sb.append("<table>\n<tr><th>Outcome</th><th>Count</th></tr>\n");
            for (OperationalSummary.DecisionOutcomeDistribution d : outcomeRows) {
                sb.append("<tr><td>")
                        .append(escape(d.getOutcome()))
                        .append("</td><td>")
                        .append(d.getCount())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        sb.append("<p>Oversight coverage rate : <strong>")
                .append(formatPercent(os.getOversightCoverageRate() * 100.0))
                .append(" %</strong></p>\n");
    }

    private static void renderModelsInPeriod(StringBuilder sb, AiDecisionAuditReport s) {
        if (s.getModelsInPeriodCount() == 0) return;
        sb.append("<h3>Models registered in period</h3>\n<table>\n");
        sb.append(
                "<tr><th>Model ID</th><th>Version</th><th>Version hash</th><th>Domain</th>"
                        + "<th>Status</th><th>Effective period (HLC)</th></tr>\n");
        for (ModelRegistrationSummary m : s.getModelsInPeriodList()) {
            sb.append("<tr><td>")
                    .append(escape(m.getModelId()))
                    .append("</td><td>")
                    .append(escape(m.getModelVersion()))
                    .append("</td><td class=\"hash\">")
                    .append(shortHex(m.getModelVersionHash()))
                    .append("</td><td>")
                    .append(escape(m.getApplicableToDomain()))
                    .append("</td><td>")
                    .append(escape(m.getRegistrationStatus()))
                    .append("</td><td>")
                    .append(m.getEffectiveFromHlc())
                    .append(" → ")
                    .append(m.getEffectiveUntilHlc())
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderDatasetsInPeriod(StringBuilder sb, AiDecisionAuditReport s) {
        if (s.getDatasetsInPeriodCount() == 0) return;
        sb.append("<h3>Datasets referenced in period</h3>\n<table>\n");
        sb.append(
                "<tr><th>Dataset ID</th><th>Version</th><th>Hash</th><th>Role</th>"
                        + "<th>Personal data</th></tr>\n");
        for (DatasetReferenceSummary d : s.getDatasetsInPeriodList()) {
            sb.append("<tr><td>")
                    .append(escape(d.getDatasetId()))
                    .append("</td><td>")
                    .append(escape(d.getDatasetVersion()))
                    .append("</td><td class=\"hash\">")
                    .append(shortHex(d.getDatasetHash()))
                    .append("</td><td>")
                    .append(escape(d.getDatasetRole()))
                    .append("</td><td>")
                    .append(d.getContainsPersonalData() ? "✓" : "✗")
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderBiasAndTampering(StringBuilder sb, AiDecisionAuditReport s) {
        if (s.getBiasObservationsCount() > 0) {
            sb.append("<h3>Bias monitoring</h3>\n<table>\n");
            sb.append(
                    "<tr><th>Model</th><th>Period (HLC)</th><th>Metrics</th>"
                            + "<th>Within threshold</th><th>Action taken</th></tr>\n");
            for (BiasMonitoringSummary b : s.getBiasObservationsList()) {
                sb.append("<tr><td>")
                        .append(escape(b.getModelId()))
                        .append("</td><td>")
                        .append(b.getMonitoringPeriodFromHlc())
                        .append(" → ")
                        .append(b.getMonitoringPeriodToHlc())
                        .append("</td><td>")
                        .append(b.getMetricsCount())
                        .append("</td><td>")
                        .append(b.getWithinThresholdCount())
                        .append("</td><td>")
                        .append(escape(b.getActionTaken()))
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        if (s.getTamperingObservationsCount() > 0) {
            sb.append("<div class=\"alert\">TAMPERING OBSERVATIONS DETECTED (")
                    .append(s.getTamperingObservationsCount())
                    .append(")</div>\n");
            sb.append("<table>\n");
            sb.append(
                    "<tr><th>Detected at HLC</th><th>Type</th><th>First divergence seq</th>"
                            + "<th>Resolved</th><th>Resolution event hash</th></tr>\n");
            for (TamperingObservation t : s.getTamperingObservationsList()) {
                sb.append("<tr><td>")
                        .append(t.getDetectedAtHlc())
                        .append("</td><td>")
                        .append(escape(t.getDetectionType()))
                        .append("</td><td>")
                        .append(t.getFirstDivergenceSeq())
                        .append("</td><td>")
                        .append(t.getResolved() ? "✓" : "✗")
                        .append("</td><td class=\"hash\">")
                        .append(shortHex(t.getResolutionEventHash()))
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
    }

    private static void renderHumanOversight(StringBuilder sb, AiDecisionAuditReport s) {
        HumanOversightStatistics o = s.getOversightStats();
        // Render only when at least one field is non-default.
        if (o.getTotalInferencesInPeriod() == 0
                && o.getInferencesWithOversight() == 0
                && o.getOversightActionsApprove() == 0
                && o.getOversightActionsOverride() == 0
                && o.getOversightActionsReject() == 0
                && o.getDistinctReviewerFingerprintsCount() == 0) {
            return;
        }
        sb.append("<h3>Human oversight statistics</h3>\n<table>\n");
        sb.append("<tr><th>Total inferences in period</th><td>")
                .append(o.getTotalInferencesInPeriod())
                .append("</td></tr>\n");
        sb.append("<tr><th>Inferences with oversight</th><td>")
                .append(o.getInferencesWithOversight())
                .append("</td></tr>\n");
        sb.append("<tr><th>Oversight ratio (%)</th><td>")
                .append(formatPercent(o.getOversightRatioPercent()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Actions — approve</th><td>")
                .append(o.getOversightActionsApprove())
                .append("</td></tr>\n");
        sb.append("<tr><th>Actions — override</th><td>")
                .append(o.getOversightActionsOverride())
                .append("</td></tr>\n");
        sb.append("<tr><th>Actions — reject</th><td>")
                .append(o.getOversightActionsReject())
                .append("</td></tr>\n");
        sb.append("<tr><th>Distinct reviewers</th><td>")
                .append(o.getDistinctReviewerFingerprintsCount())
                .append("</td></tr>\n");
        sb.append("</table>\n");
    }

    private static void renderInferenceStats(StringBuilder sb, AiDecisionAuditReport s) {
        InferenceStatistics i = s.getInferenceStats();
        if (i.getTotalInferences() == 0
                && i.getInferencesByModelMap().isEmpty()
                && i.getDecisionsByOutcomeMap().isEmpty()) {
            return;
        }
        sb.append("<h3>Inference statistics</h3>\n<table>\n");
        sb.append("<tr><th>Total inferences</th><td>")
                .append(i.getTotalInferences())
                .append("</td></tr>\n");
        sb.append("<tr><th>Average confidence</th><td>")
                .append(formatDouble(i.getAvgConfidenceScore()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Low confidence count</th><td>")
                .append(i.getLowConfidenceCount())
                .append("</td></tr>\n");
        sb.append("</table>\n");

        if (!i.getInferencesByModelMap().isEmpty()) {
            sb.append("<table>\n<tr><th>Model</th><th>Count</th></tr>\n");
            for (Map.Entry<String, Long> e :
                    new TreeMap<>(i.getInferencesByModelMap()).entrySet()) {
                sb.append("<tr><td>")
                        .append(escape(e.getKey()))
                        .append("</td><td>")
                        .append(e.getValue())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        if (!i.getDecisionsByOutcomeMap().isEmpty()) {
            sb.append("<table>\n<tr><th>Outcome</th><th>Count</th></tr>\n");
            for (Map.Entry<String, Long> e :
                    new TreeMap<>(i.getDecisionsByOutcomeMap()).entrySet()) {
                sb.append("<tr><td>")
                        .append(escape(e.getKey()))
                        .append("</td><td>")
                        .append(e.getValue())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
    }

    private static void renderBiometricStats(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasBiometricStats()) return;
        BiometricMatchStatistics b = s.getBiometricStats();
        if (b.getTotalMatches() == 0) return;
        sb.append("<h3>Biometric matching activity (Article 12.4)</h3>\n<table>\n");
        sb.append("<tr><th>Total matches</th><td>")
                .append(b.getTotalMatches())
                .append("</td></tr>\n");
        sb.append("<tr><th>Matches with oversight</th><td>")
                .append(b.getMatchesWithOversight())
                .append("</td></tr>\n");
        sb.append("<tr><th>Real-time in public count</th><td>")
                .append(b.getRealTimeInPublicCount())
                .append("</td></tr>\n");
        sb.append("</table>\n");
        if (!b.getMatchesByModalityMap().isEmpty()) {
            sb.append("<table>\n<tr><th>Modality</th><th>Count</th></tr>\n");
            for (Map.Entry<String, Long> e :
                    new TreeMap<>(b.getMatchesByModalityMap()).entrySet()) {
                sb.append("<tr><td>")
                        .append(escape(e.getKey()))
                        .append("</td><td>")
                        .append(e.getValue())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
    }

    private static void renderOperatorStats(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasOperatorStats()) return;
        OperatorActivityStatistics o = s.getOperatorStats();
        if (o.getTotalSessions() == 0) return;
        sb.append("<h3>Operator activity (Article 12.2(a))</h3>\n<table>\n");
        sb.append("<tr><th>Total sessions</th><td>")
                .append(o.getTotalSessions())
                .append("</td></tr>\n");
        sb.append("<tr><th>Sessions with identified operator</th><td>")
                .append(o.getSessionsWithIdentifiedOperator())
                .append("</td></tr>\n");
        sb.append("<tr><th>Sessions without identified operator</th><td>")
                .append(o.getSessionsWithoutIdentifiedOperator())
                .append("</td></tr>\n");
        sb.append("<tr><th>Identification coverage (%)</th><td>")
                .append(formatPercent(o.getIdentificationCoveragePercent()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Total handovers</th><td>")
                .append(o.getTotalHandovers())
                .append("</td></tr>\n");
        sb.append("</table>\n");
    }

    // ------------------------------------------------------------------
    // Section 5 — Representative Decisions (Layer 3)
    // ------------------------------------------------------------------

    private static void renderRepresentativeDecisions(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasRepresentativeSample()) return;
        RepresentativeSample rs = s.getRepresentativeSample();
        if (rs.getSamplesCount() == 0) return;
        sb.append("<h2>Representative Decisions</h2>\n");
        sb.append("<p>Sampling strategy : <strong>")
                .append(escape(rs.getSamplingStrategy()))
                .append("</strong>, requested sample size ")
                .append(rs.getSampleSize())
                .append(", selected ")
                .append(rs.getSamplesCount())
                .append(".</p>\n");
        sb.append("<table>\n");
        sb.append(
                "<tr><th>chain_seq</th><th>Event hash</th><th>Timestamp (UTC)</th>"
                        + "<th>Actor</th><th>Subject</th><th>Decision</th><th>Oversight</th></tr>\n");
        for (RepresentativeSample.SampleDecision d : rs.getSamplesList()) {
            sb.append("<tr><td>")
                    .append(d.getChainSeq())
                    .append("</td><td class=\"hash\">")
                    .append(shortHex(d.getEventHash()))
                    .append("</td><td>")
                    .append(escape(d.getTimestampIso()))
                    .append("</td><td>")
                    .append(
                            escape(
                                    RenderDecorations.actorDisplay(
                                            d.getActor().getId(),
                                            d.getActor().getVersion(),
                                            d.getActor().getType())))
                    .append("</td><td>")
                    .append(escape(d.getSubject().getType()))
                    .append(" / <code class=\"hash\">")
                    .append(shortHexString(d.getSubject().getPseudonymizedId()))
                    .append("</code></td><td>")
                    .append(
                            escape(
                                    RenderDecorations.decisionOptionOrDash(
                                            d.getDecision().getSelectedOption())))
                    .append(" (conf ")
                    .append(formatDouble(d.getDecision().getConfidence()))
                    .append(")</td><td>");
            if (d.hasOversight()) {
                sb.append(escape(d.getOversight().getAction()))
                        .append(" by <code class=\"hash\">")
                        .append(shortHexString(d.getOversight().getReviewerPseudonym()))
                        .append("</code>");
            } else {
                sb.append("—");
            }
            sb.append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    // ------------------------------------------------------------------
    // Section 6 — Framework Mapping (Layer 4)
    // ------------------------------------------------------------------

    private static void renderFrameworkMapping(StringBuilder sb, AiDecisionAuditReport s) {
        if (!s.hasFrameworkMapping()) return;
        FrameworkMapping fm = s.getFrameworkMapping();
        sb.append("<h2>Framework Mapping</h2>\n");
        if (fm.hasEuAiAct()) {
            FrameworkMapping.Article12Mapping a12 = fm.getEuAiAct();
            if (a12.getSubsectionsCoveredCount() > 0) {
                sb.append("<h3>EU AI Act Article 12</h3>\n<table>\n");
                sb.append("<tr><th>Subsection</th><th>Events</th></tr>\n");
                for (int i = 0; i < a12.getSubsectionsCoveredCount(); i++) {
                    sb.append("<tr><td>")
                            .append(escape(a12.getSubsectionsCovered(i)))
                            .append("</td><td>")
                            .append(
                                    i < a12.getEventsPerSubsectionCount()
                                            ? a12.getEventsPerSubsection(i)
                                            : 0)
                            .append("</td></tr>\n");
                }
                sb.append("</table>\n");
            }
        }
        if (fm.hasNistAiRmf() && fm.getNistAiRmf().getFunctionsCoveredCount() > 0) {
            sb.append("<h3>NIST AI RMF</h3>\n<p>");
            sb.append(escape(String.join(", ", fm.getNistAiRmf().getFunctionsCoveredList())));
            sb.append("</p>\n");
        }
        if (fm.hasIso42001() && fm.getIso42001().getClausesCoveredCount() > 0) {
            sb.append("<h3>ISO/IEC 42001</h3>\n<p>");
            sb.append(escape(String.join(", ", fm.getIso42001().getClausesCoveredList())));
            sb.append("</p>\n");
        }
        if (fm.hasIso24970() && fm.getIso24970().getClausesCoveredCount() > 0) {
            sb.append("<h3>prEN ISO/IEC 24970</h3>\n<p>");
            sb.append(escape(String.join(", ", fm.getIso24970().getClausesCoveredList())));
            sb.append("</p>\n");
        }
    }

    // ------------------------------------------------------------------
    // Section 7 — Independent Verification (Layer 5)
    // ------------------------------------------------------------------

    private static void renderIndependentVerification(StringBuilder sb, AiDecisionAuditReport s) {
        sb.append("<h2>Independent Verification</h2>\n");
        sb.append(
                "<p>The contents of this report can be verified offline. The verifier checks"
                        + " : (1) the canonical SHA-256 hash of the report payload matches the value in"
                        + " the embedded Attestation ; (2) the ECDSA P-256 signature verifies under the"
                        + " supplied public key ; (3) every TSA anchor's chain-head value is consistent"
                        + " with the chain-root recomputation.</p>\n");
        sb.append("<div class=\"verify-block\">$ carvetrace verify &lt;report-file&gt;")
                .append(" --public-key &lt;producer.pem&gt;</div>\n");
        sb.append(
                "<p style=\"font-size:9pt;\">Maven coordinates : <code>ma.aryamind:carvetrace-verify</code>"
                        + " (Apache 2.0, available from Maven Central).</p>\n");
    }

    // ------------------------------------------------------------------
    // Section 8 — Footer
    // ------------------------------------------------------------------

    private static void renderFooter(StringBuilder sb, AiDecisionAuditReport s) {
        sb.append(
                "<p style=\"font-size:9pt;color:#555;margin-top:24pt;\">"
                        + "Cryptographic attestation embedded in the document head as"
                        + " base64-encoded AiDecisionAuditReport proto bytes. Verify offline"
                        + " with <code>carvetrace verify &lt;file&gt;</code>.</p>\n");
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

    private static String escape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
