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
 * HTML renderer for a {@link RenderedAiDecisionAuditReport}. Mirrors {@code HtmlReportRenderer} and
 * {@code TamperReportHtmlRenderer} : self-contained XHTML with the supplement bytes embedded as
 * base64 in a non-rendered {@code <script
 * type="application/x-carvetrace-annex-iv-attestation+json">} tag.
 *
 * <p>Reproducibility : same {@link RenderedAiDecisionAuditReport} → byte-identical bytes.
 */
public final class AiDecisionAuditHtmlRenderer {

    /** MIME-style discriminator for the embedded Annex IV supplement tag / PDF attachment. */
    public static final String MIME_TYPE = "application/x-carvetrace-annex-iv-attestation+json";

    /** Name of the embedded file inside PDF outputs. */
    public static final String PDF_ATTACHMENT_NAME = "carvetrace-annex-iv-attestation.proto";

    private AiDecisionAuditHtmlRenderer() {}

    public static byte[] render(RenderedAiDecisionAuditReport rendered) {
        return renderXhtml(rendered).getBytes(StandardCharsets.UTF_8);
    }

    /** Exposed so {@link AiDecisionAuditPdfRenderer} can reuse the XHTML body. */
    public static String renderXhtml(RenderedAiDecisionAuditReport rendered) {
        AnnexIvAuditTrailSupplement s = rendered.supplement();
        String body = renderBody(s);
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(s.toByteArray());
        StringBuilder sb = new StringBuilder(8192);
        sb.append("<!DOCTYPE html>\n");
        sb.append("<html lang=\"en\" xmlns=\"http://www.w3.org/1999/xhtml\">\n");
        sb.append("<head>\n");
        sb.append("<meta charset=\"utf-8\"/>\n");
        sb.append("<title>AI Act Annex IV Audit Trail Supplement</title>\n");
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
    public static String renderBody(AnnexIvAuditTrailSupplement s) {
        StringBuilder sb = new StringBuilder(8192);
        renderCover(sb, s);
        renderSection1SystemOverview(sb, s);
        renderSection2Datasets(sb, s);
        renderSection3RiskManagement(sb, s);
        renderSection4HumanOversight(sb, s);
        renderSection5AuditTrailIntegrity(sb, s);
        renderSection6InferenceStatistics(sb, s);
        renderFooter(sb, s);
        return sb.toString();
    }

    private static String css() {
        return "html, body { margin: 0; padding: 0; background: #ffffff; color: #1a1a1a; }\n"
                + "body { font-family: 'Georgia', serif; font-size: 11pt; line-height: 1.45; }\n"
                + "main.carve-report { max-width: 720px; margin: 0 auto; padding: 24pt; }\n"
                + "h1 { font-size: 18pt; margin: 0 0 4pt 0; font-weight: normal; }\n"
                + "h2 { font-size: 13pt; margin: 18pt 0 6pt 0; font-weight: bold;"
                + " border-bottom: 1px solid #1a1a1a; padding-bottom: 2pt; }\n"
                + ".verdict { padding: 8pt 12pt; border: 2px solid #1a1a1a; margin: 8pt 0;"
                + " font-size: 12pt; font-weight: bold; }\n"
                + ".verdict.verified { border-color: #1e7c34; color: #1e7c34; }\n"
                + ".verdict.tampering { border-color: #c5221f; color: #c5221f; }\n"
                + ".alert { padding: 8pt 12pt; border: 2px solid #c5221f; color: #c5221f;"
                + " margin: 8pt 0; font-size: 11pt; font-weight: bold; }\n"
                + "table { border-collapse: collapse; width: 100%; margin: 8pt 0;"
                + " font-family: 'Menlo', 'Consolas', monospace; font-size: 10pt; }\n"
                + "td, th { padding: 4pt 8pt; border: 1px solid #c0c0c0; text-align: left;"
                + " vertical-align: top; }\n"
                + "th { background: #f3f3f3; font-weight: bold; }\n"
                + ".hash { font-family: 'Menlo', 'Consolas', monospace; font-size: 9pt;"
                + " word-break: break-all; }\n";
    }

    private static void renderCover(StringBuilder sb, AnnexIvAuditTrailSupplement s) {
        sb.append("<h1>AI Act Annex IV Audit Trail Supplement</h1>\n");

        String verdict = s.getAuditTrail().getIntegrityVerdict();
        String css = "VERIFIED".equalsIgnoreCase(verdict) ? "verified" : "tampering";
        sb.append("<div class=\"verdict ")
                .append(css)
                .append("\">Integrity verdict : ")
                .append(escape(verdict.isEmpty() ? "UNKNOWN" : verdict))
                .append("</div>\n");

        sb.append("<h2>Cover</h2>\n<table>\n");
        sb.append("<tr><th>Supplement ID</th><td>")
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
        sb.append("<tr><th>Producer key fingerprint</th><td class=\"hash\">")
                .append(hex(s.getProducerKeyFingerprint()))
                .append("</td></tr>\n");
        if (!s.getSourceName().isEmpty()) {
            sb.append("<tr><th>Source name</th><td>")
                    .append(escape(s.getSourceName()))
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderSection1SystemOverview(
            StringBuilder sb, AnnexIvAuditTrailSupplement s) {
        sb.append("<h2>Section 1 — System Overview</h2>\n");
        sb.append("<p>Models registered or in effect during the reporting period : ")
                .append(s.getModelsInPeriodCount())
                .append(".</p>\n");
        if (s.getModelsInPeriodCount() == 0) {
            sb.append("<p><em>No model registrations recorded for this period.</em></p>\n");
            return;
        }
        sb.append("<table>\n");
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

    private static void renderSection2Datasets(StringBuilder sb, AnnexIvAuditTrailSupplement s) {
        sb.append("<h2>Section 2 — Datasets Used</h2>\n");
        sb.append("<p>Datasets referenced during the reporting period : ")
                .append(s.getDatasetsInPeriodCount())
                .append(".</p>\n");
        if (s.getDatasetsInPeriodCount() == 0) {
            sb.append("<p><em>No dataset references recorded for this period.</em></p>\n");
            return;
        }
        sb.append("<table>\n");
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

    private static void renderSection3RiskManagement(
            StringBuilder sb, AnnexIvAuditTrailSupplement s) {
        sb.append("<h2>Section 3 — Risk Management</h2>\n");
        sb.append("<p>Bias monitoring observations in period : ")
                .append(s.getBiasObservationsCount())
                .append(".</p>\n");
        if (s.getBiasObservationsCount() > 0) {
            sb.append("<table>\n");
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
        } else {
            sb.append("<p><em>No bias observations recorded for this period.</em></p>\n");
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

    private static void renderSection4HumanOversight(
            StringBuilder sb, AnnexIvAuditTrailSupplement s) {
        HumanOversightStatistics o = s.getOversightStats();
        sb.append("<h2>Section 4 — Human Oversight</h2>\n");
        sb.append("<table>\n");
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

    private static void renderSection5AuditTrailIntegrity(
            StringBuilder sb, AnnexIvAuditTrailSupplement s) {
        AuditTrailIntegrity a = s.getAuditTrail();
        sb.append("<h2>Section 5 — Audit Trail Integrity</h2>\n");
        String verdict = a.getIntegrityVerdict();
        String css = "VERIFIED".equalsIgnoreCase(verdict) ? "verified" : "tampering";
        sb.append("<div class=\"verdict ")
                .append(css)
                .append("\">")
                .append(escape(verdict.isEmpty() ? "UNKNOWN" : verdict))
                .append("</div>\n");
        sb.append("<table>\n");
        sb.append("<tr><th>Range Merkle root</th><td class=\"hash\">")
                .append(shortHex(a.getRangeMerkleRoot()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Range first seq</th><td>")
                .append(a.getRangeFirstSeq())
                .append("</td></tr>\n");
        sb.append("<tr><th>Range last seq</th><td>")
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
        sb.append("<tr><th>TSA anchors</th><td>")
                .append(s.getTsaAnchorsCount())
                .append("</td></tr>\n");
        sb.append("</table>\n");

        if (s.getTsaAnchorsCount() > 0) {
            sb.append("<table>\n");
            sb.append(
                    "<tr><th>Provider</th><th>Anchor HLC</th><th>Chain head at anchor</th></tr>\n");
            for (TsaAnchor t : s.getTsaAnchorsList()) {
                sb.append("<tr><td>")
                        .append(escape(t.getTsaProvider()))
                        .append("</td><td>")
                        .append(t.getAnchorTimeHlc())
                        .append("</td><td class=\"hash\">")
                        .append(shortHex(t.getChainHeadAtAnchor()))
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
    }

    private static void renderSection6InferenceStatistics(
            StringBuilder sb, AnnexIvAuditTrailSupplement s) {
        InferenceStatistics i = s.getInferenceStats();
        sb.append("<h2>Section 6 — Inference Statistics</h2>\n");
        sb.append("<table>\n");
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
            sb.append("<h3 style=\"font-size:11pt;\">Inferences by model</h3>\n");
            sb.append("<table>\n");
            sb.append("<tr><th>Model ID</th><th>Count</th></tr>\n");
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
            sb.append("<h3 style=\"font-size:11pt;\">Decisions by outcome</h3>\n");
            sb.append("<table>\n");
            sb.append("<tr><th>Outcome</th><th>Count</th></tr>\n");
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

    private static void renderFooter(StringBuilder sb, AnnexIvAuditTrailSupplement s) {
        sb.append(
                "<p style=\"font-size:9pt;color:#555;margin-top:24pt;\">"
                        + "Cryptographic attestation embedded in the document head as"
                        + " base64-encoded AnnexIvAuditTrailSupplement proto bytes. Verify offline"
                        + " with <code>carvetrace verify &lt;file&gt;</code>.</p>\n");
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

    private static String escape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
