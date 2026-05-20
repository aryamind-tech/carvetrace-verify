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
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

/**
 * HTML renderer for the coverage shape ({@link AiEvidenceCoverageReport}). Mirrors {@code
 * AiDecisionAuditHtmlRenderer} with the same 8-section layout (Phase 4a) adapted to the coverage
 * proto's fields :
 *
 * <ol>
 *   <li>Header (with privacy-mode badge)
 *   <li>Cryptographic Integrity Verification (producer fingerprint, TSA anchors)
 *   <li>Temporal Attestation Coverage (TsaCoverage when present)
 *   <li>Operational Summary (article verdicts table + OperationalSummary aggregates when set)
 *   <li>Representative Decisions (RepresentativeSample when present)
 *   <li>Framework Mapping (FrameworkMapping when present)
 *   <li>Independent Verification (carvetrace verify command + Maven coords)
 *   <li>Footer
 * </ol>
 *
 * <p>Risk callout (Q5) renders ABOVE Operational Summary when {@code
 * operational_summary.risk_indicators} is non-empty — same anti-pattern guard as audit shape.
 *
 * <p>Reproducibility : same {@link RenderedAiEvidenceCoverageReport} → byte-identical bytes.
 */
public final class AiEvidenceCoverageHtmlRenderer {

    /** MIME-style discriminator for the embedded coverage-report tag / PDF attachment. */
    public static final String MIME_TYPE = "application/x-carvetrace-ai-evidence-coverage+json";

    /** Name of the embedded file inside PDF outputs. */
    public static final String PDF_ATTACHMENT_NAME = "carvetrace-ai-evidence-coverage.proto";

    private AiEvidenceCoverageHtmlRenderer() {}

    public static byte[] render(RenderedAiEvidenceCoverageReport rendered) {
        return renderXhtml(rendered).getBytes(StandardCharsets.UTF_8);
    }

    /** Exposed so {@link AiEvidenceCoveragePdfRenderer} can reuse the XHTML body. */
    public static String renderXhtml(RenderedAiEvidenceCoverageReport rendered) {
        AiEvidenceCoverageReport r = rendered.report();
        String body = renderBody(r);
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(r.toByteArray());
        StringBuilder sb = new StringBuilder(16384);
        sb.append("<!DOCTYPE html>\n");
        sb.append("<html lang=\"en\" xmlns=\"http://www.w3.org/1999/xhtml\">\n");
        sb.append("<head>\n");
        sb.append("<meta charset=\"utf-8\"/>\n");
        sb.append("<title>AI Evidence Coverage Report</title>\n");
        sb.append("<style>\n").append(css()).append("</style>\n");
        sb.append("<script type=\"")
                .append(MIME_TYPE)
                .append("\" id=\"carvetrace-ai-evidence-coverage-attestation\">\n");
        sb.append(b64);
        sb.append("\n</script>\n");
        sb.append("</head>\n");
        sb.append("<body>\n<main class=\"carve-report\">\n");
        sb.append(body);
        sb.append("</main>\n</body>\n</html>\n");
        return sb.toString();
    }

    public static String renderBody(AiEvidenceCoverageReport r) {
        StringBuilder sb = new StringBuilder(8192);
        renderHeader(sb, r);
        renderRiskCallout(sb, r);
        renderCryptographicIntegrity(sb, r);
        renderTemporalAttestationCoverage(sb, r);
        renderOperationalSummary(sb, r);
        renderRepresentativeDecisions(sb, r);
        renderFrameworkMapping(sb, r);
        renderIndependentVerification(sb, r);
        renderFooter(sb, r);
        return sb.toString();
    }

    // CSS shared with audit shape — keep the visual identity consistent.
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
                + ".verdict.covered { border-color: #1e7c34; color: #1e7c34; }\n"
                + ".verdict.partial { border-color: #b07a00; color: #b07a00; }\n"
                + ".verdict.gap { border-color: #c5221f; color: #c5221f; }\n"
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
                + " font-size: 9pt; margin: 6pt 0; white-space: pre-wrap; }\n"
                + ".verdict-cell.COVERED { color: #1e7c34; font-weight: bold; }\n"
                + ".verdict-cell.PARTIAL { color: #b07a00; font-weight: bold; }\n"
                + ".verdict-cell.GAP { color: #c5221f; font-weight: bold; }\n";
    }

    // ------------------------------------------------------------------
    // Header
    // ------------------------------------------------------------------

    private static void renderHeader(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("<h1>AI Evidence Coverage Report");
        if (!r.getPrivacyMode().isEmpty()) {
            String mode = r.getPrivacyMode();
            sb.append("<span class=\"privacy-badge ")
                    .append(privacyBadgeClass(mode))
                    .append("\">")
                    .append(escape(mode))
                    .append("</span>");
        }
        sb.append("</h1>\n");

        String overall = r.getOverallStatus();
        String css =
                switch (overall.toUpperCase(java.util.Locale.ROOT)) {
                    case "COVERED" -> "covered";
                    case "PARTIAL" -> "partial";
                    case "GAP" -> "gap";
                    default -> "partial";
                };
        sb.append("<div class=\"verdict ")
                .append(css)
                .append("\">Overall coverage : ")
                .append(escape(overall.isEmpty() ? "UNKNOWN" : overall))
                .append(" (")
                .append(r.getArticlesCoveredCount())
                .append(" / ")
                .append(r.getArticlesTotalCount())
                .append(" subsections)</div>\n");

        sb.append("<table>\n");
        sb.append("<tr><th>Schema version</th><td>")
                .append(escape(r.getSchemaVersion()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Period (HLC)</th><td>")
                .append(r.getPeriodFromHlc())
                .append(" → ")
                .append(r.getPeriodToHlc())
                .append("</td></tr>\n");
        sb.append("<tr><th>Generated at HLC</th><td>")
                .append(r.getGeneratedAtHlc())
                .append("</td></tr>\n");
        if (!r.getGeneratedAtUtc().isEmpty()) {
            sb.append("<tr><th>Generated at UTC</th><td>")
                    .append(escape(r.getGeneratedAtUtc()))
                    .append("</td></tr>\n");
        }
        sb.append("<tr><th>Producer ID</th><td>")
                .append(escape(r.getProducerId()))
                .append("</td></tr>\n");
        if (!r.getGeneratedByOperatorPseudonym().isEmpty()) {
            sb.append("<tr><th>Generated by (operator pseudonym)</th><td class=\"hash\">")
                    .append(shortHexString(r.getGeneratedByOperatorPseudonym()))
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
    // Risk callout (Q5) — above Operational Summary
    // ------------------------------------------------------------------

    private static void renderRiskCallout(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasOperationalSummary()) return;
        OperationalSummary os = r.getOperationalSummary();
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
    // Cryptographic Integrity Verification
    // ------------------------------------------------------------------

    private static void renderCryptographicIntegrity(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("<h2>Cryptographic Integrity Verification</h2>\n");
        sb.append("<table>\n");
        sb.append("<tr><th>Producer key fingerprint</th><td class=\"hash\">")
                .append(hex(r.getProducerKeyFingerprint()))
                .append("</td></tr>\n");
        if (r.hasAttestation()) {
            sb.append("<tr><th>Canonical hash</th><td class=\"hash\">")
                    .append(shortHex(r.getAttestation().getCanonicalHash()))
                    .append("</td></tr>\n");
            sb.append("<tr><th>Signature algorithm</th><td>")
                    .append(escape(r.getAttestation().getSignatureAlgorithm()))
                    .append("</td></tr>\n");
        }
        sb.append("<tr><th>TSA anchor count</th><td>")
                .append(r.getTsaAnchorsCount())
                .append("</td></tr>\n");
        sb.append("</table>\n");

        if (r.getTsaAnchorsCount() > 0) {
            sb.append("<h3>TSA anchors</h3>\n<table>\n");
            sb.append(
                    "<tr><th>Provider</th><th>Anchor HLC</th><th>Chain head at anchor</th>"
                            + "<th>Covers chain_seq</th></tr>\n");
            for (TsaAnchor t : r.getTsaAnchorsList()) {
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
    // Temporal Attestation Coverage
    // ------------------------------------------------------------------

    private static void renderTemporalAttestationCoverage(
            StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasTsaCoverage()) return;
        TsaCoverage tc = r.getTsaCoverage();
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
    // Operational Summary — article verdicts table is the primary content
    // ------------------------------------------------------------------

    private static void renderOperationalSummary(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("<h2>Operational Summary</h2>\n");
        renderArticleVerdicts(sb, r);
        renderOperationalAggregates(sb, r);
    }

    private static void renderArticleVerdicts(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (r.getArticleVerdictsCount() == 0) return;
        sb.append("<h3>Article 12 subsection verdicts</h3>\n<table>\n");
        sb.append(
                "<tr><th>Article</th><th>Verdict</th><th>Mechanism</th><th>Events</th>"
                        + "<th>Recommendation</th></tr>\n");
        for (ArticleVerdict v : r.getArticleVerdictsList()) {
            sb.append("<tr><td>")
                    .append(escape(v.getArticleReference()))
                    .append("</td><td class=\"verdict-cell ")
                    .append(escape(v.getVerdict()))
                    .append("\">")
                    .append(escape(v.getVerdict()))
                    .append("</td><td>")
                    .append(escape(v.getMechanism()))
                    .append("</td><td>")
                    .append(v.getEventsCount())
                    .append("</td><td>")
                    .append(escape(v.getRecommendation()))
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderOperationalAggregates(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasOperationalSummary()) return;
        OperationalSummary os = r.getOperationalSummary();
        sb.append("<h3>Decision counts</h3>\n");
        sb.append("<p>Total events : ").append(os.getTotalEvents()).append("</p>\n");
        if (os.getCountsByEventTypeCount() > 0) {
            sb.append("<table>\n<tr><th>Event type (schema_hash hex)</th><th>Count</th></tr>\n");
            for (OperationalSummary.EventTypeCount c : os.getCountsByEventTypeList()) {
                sb.append("<tr><td class=\"hash\">")
                        .append(shortHexString(c.getEventType()))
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
                        .append(escape(m.getModelVersion()))
                        .append("</td><td>")
                        .append(m.getEventCount())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        if (os.getOutcomeDistributionCount() > 0) {
            sb.append("<h3>Decision outcome distribution (decoded sample)</h3>\n");
            sb.append("<table>\n<tr><th>Outcome</th><th>Count</th></tr>\n");
            for (OperationalSummary.DecisionOutcomeDistribution d :
                    os.getOutcomeDistributionList()) {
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

    // ------------------------------------------------------------------
    // Representative Decisions
    // ------------------------------------------------------------------

    private static void renderRepresentativeDecisions(
            StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasRepresentativeSample()) return;
        RepresentativeSample rs = r.getRepresentativeSample();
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
                    .append(escape(d.getActor().getId()))
                    .append(" v")
                    .append(escape(d.getActor().getVersion()))
                    .append(" (")
                    .append(escape(d.getActor().getType()))
                    .append(")</td><td>")
                    .append(escape(d.getSubject().getType()))
                    .append(" / <code class=\"hash\">")
                    .append(shortHexString(d.getSubject().getPseudonymizedId()))
                    .append("</code></td><td>")
                    .append(escape(d.getDecision().getSelectedOption()))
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
    // Framework Mapping
    // ------------------------------------------------------------------

    private static void renderFrameworkMapping(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasFrameworkMapping()) return;
        FrameworkMapping fm = r.getFrameworkMapping();
        sb.append("<h2>Framework Mapping</h2>\n");
        if (fm.hasEuAiAct() && fm.getEuAiAct().getSubsectionsCoveredCount() > 0) {
            FrameworkMapping.Article12Mapping a12 = fm.getEuAiAct();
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
    // Independent Verification
    // ------------------------------------------------------------------

    private static void renderIndependentVerification(
            StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("<h2>Independent Verification</h2>\n");
        sb.append(
                "<p>The contents of this report can be verified offline. The verifier checks"
                        + " : (1) the canonical SHA-256 hash of the report payload matches the value in"
                        + " the embedded Attestation ; (2) the ECDSA P-256 signature verifies under the"
                        + " supplied public key ; (3) every TSA anchor's chain-head value is consistent"
                        + " with the chain-root recomputation.</p>\n");
        sb.append("<div class=\"verify-block\">$ carvetrace verify &lt;report-file&gt;")
                .append(" --public-key &lt;producer.pem&gt;</div>\n");
        sb.append("<p style=\"font-size:9pt;\">Maven coordinates :")
                .append(" <code>ma.aryamind:carvetrace-verify</code>")
                .append(" (Apache 2.0, available from Maven Central).</p>\n");
    }

    private static void renderFooter(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append(
                "<p style=\"font-size:9pt;color:#555;margin-top:24pt;\">"
                        + "Cryptographic attestation embedded in the document head as"
                        + " base64-encoded AiEvidenceCoverageReport proto bytes. Verify offline"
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
