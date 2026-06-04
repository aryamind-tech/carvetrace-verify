/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import com.carvetrace.protocol.report.proto.Anomaly;
import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.protocol.report.proto.HumanOversightReference;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/**
 * HTML renderer for a {@link RenderedReport}. Produces a self-contained XHTML document with the
 * canonical attestation embedded in a non-rendered {@code <script type="application/x-carvetrace-
 * attestation+json">} tag in the document head, plus a human-readable body that auditors can read
 * without tooling.
 *
 * <p>Reproducibility : same {@link RenderedReport} → byte-identical bytes. No timestamps, no
 * randomness, no environment-dependent content.
 */
public final class HtmlReportRenderer {

    private HtmlReportRenderer() {}

    public static byte[] render(RenderedReport rendered) {
        return renderXhtml(rendered).getBytes(StandardCharsets.UTF_8);
    }

    /** Exposed so {@link PdfReportRenderer} can reuse the XHTML body. */
    public static String renderXhtml(RenderedReport rendered) {
        CanonicalReport r = rendered.report();
        StringBuilder sb = new StringBuilder(8192);
        sb.append("<!DOCTYPE html>\n");
        sb.append("<html lang=\"en\" xmlns=\"http://www.w3.org/1999/xhtml\">\n");
        sb.append("<head>\n");
        sb.append("<meta charset=\"utf-8\"/>\n");
        sb.append("<title>CarveTrace Reconciliation Report</title>\n");
        sb.append("<style>\n").append(css()).append("</style>\n");
        // Embedded attestation envelope — the offline verifier extracts this script's text content.
        sb.append("<script type=\"")
                .append(AttestationEnvelope.MIME_TYPE)
                .append("\" id=\"carvetrace-attestation\">\n");
        sb.append(new String(AttestationEnvelope.toJson(rendered), StandardCharsets.UTF_8));
        sb.append("</script>\n");
        sb.append("</head>\n");
        sb.append("<body>\n<main class=\"carve-report\">\n");
        renderHeader(sb, r);
        renderSummary(sb, r);
        renderArticle12(sb, r);
        if (hasProducerInfo(r)) renderProducer(sb, r);
        if (r.getEventManifestCount() > 0) renderEventManifest(sb, r);
        if (r.getOversightReferencesCount() > 0) renderOversightReferences(sb, r);
        if (r.getAnomaliesCount() > 0) renderAnomalies(sb, r);
        if (r.getTsaAnchorsCount() > 0) renderTsaAnchors(sb, r);
        renderCryptoFooter(sb, r);
        sb.append("</main>\n</body>\n</html>\n");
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
                + " font-size: 12pt; }\n"
                + ".verdict.verified { border-color: #1e7c34; color: #1e7c34; }\n"
                + ".verdict.gaps { border-color: #e37400; color: #e37400; }\n"
                + ".verdict.tampering { border-color: #c5221f; color: #c5221f; }\n"
                + "table { border-collapse: collapse; width: 100%; margin: 8pt 0;"
                + " font-family: 'Menlo', 'Consolas', monospace; font-size: 10pt; }\n"
                + "td, th { padding: 4pt 8pt; border: 1px solid #c0c0c0; text-align: left;"
                + " vertical-align: top; }\n"
                + "th { background: #f3f3f3; font-weight: bold; }\n"
                + ".hash { font-family: 'Menlo', 'Consolas', monospace; font-size: 9pt;"
                + " word-break: break-all; }\n";
    }

    private static void renderHeader(StringBuilder sb, CanonicalReport r) {
        sb.append("<h1>CarveTrace Reconciliation Report</h1>\n");
        String css =
                switch (r.getVerdict()) {
                    case VERIFIED -> "verified";
                    case PASSED_WITH_GAPS -> "gaps";
                    case TAMPERING_DETECTED -> "tampering";
                    default -> "";
                };
        sb.append("<div class=\"verdict ")
                .append(css)
                .append("\">Verdict : ")
                .append(r.getVerdict().name())
                .append("</div>\n");
    }

    private static void renderSummary(StringBuilder sb, CanonicalReport r) {
        sb.append("<h2>Summary</h2>\n<table>\n");
        sb.append("<tr><th>Carve data source</th><td>")
                .append(escape(r.getCarveDataSource()))
                .append("</td></tr>\n");
        sb.append("<tr><th>External source</th><td>")
                .append(escape(r.getExternalSource()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Source type</th><td>")
                .append(escape(r.getSourceType()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Period (HLC)</th><td>")
                .append(r.getPeriodFromHlc())
                .append(" → ")
                .append(r.getPeriodToHlc())
                .append("</td></tr>\n");
        if (!r.getPeriodFromUtc().isEmpty() || !r.getPeriodToUtc().isEmpty()) {
            sb.append("<tr><th>Period (UTC)</th><td>")
                    .append(escape(r.getPeriodFromUtc()))
                    .append(" → ")
                    .append(escape(r.getPeriodToUtc()))
                    .append("</td></tr>\n");
        }
        if (!r.getGeneratedAtUtc().isEmpty()) {
            sb.append("<tr><th>Generated at (UTC)</th><td>")
                    .append(escape(r.getGeneratedAtUtc()))
                    .append("</td></tr>\n");
        }
        sb.append("<tr><th>Events in chain</th><td>")
                .append(r.getEventsCount())
                .append("</td></tr>\n");
        // CARVETRACE.LAW_INDEPENDENCE Phase T — honest no-external-source label (see
        // MarkdownReportRenderer for the rationale ; both renderers stay consistent).
        long matched = r.getMatchedCount();
        long anomalies = r.getAnomaliesCount();
        long sourceRows = r.getSourceRowsCount();
        if (matched == 0L && anomalies == 0L && sourceRows == 0L) {
            sb.append(
                    "<tr><th>External reconciliation</th><td>no external source provided —"
                            + " chain-internal verification only</td></tr>\n");
        } else {
            sb.append("<tr><th>Source rows</th><td>")
                    .append(sourceRows)
                    .append("</td></tr>\n");
            sb.append("<tr><th>Matched</th><td>").append(matched).append("</td></tr>\n");
            sb.append("<tr><th>Anomalies</th><td>")
                    .append(anomalies)
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderArticle12(StringBuilder sb, CanonicalReport r) {
        Article12Coverage cov = r.getArticle12Mapping();
        sb.append("<h2>Capability coverage</h2>\n<table>\n");
        sb.append("<tr><th>Capability</th><th>Status</th></tr>\n");
        sb.append("<tr><td>Chain emission</td><td>")
                .append(cov.getArticle121().name())
                .append("</td></tr>\n");
        sb.append("<tr><td>Operator-session integrity</td><td>")
                .append(cov.getArticle122A().name())
                .append("</td></tr>\n");
        sb.append("<tr><td>Reference-data provenance</td><td>")
                .append(cov.getArticle122B().name())
                .append("</td></tr>\n");
        sb.append("<tr><td>AI decision recorded</td><td>")
                .append(cov.getArticle122C().name())
                .append("</td></tr>\n");
        sb.append("<tr><td>Human-oversight recorded</td><td>")
                .append(cov.getArticle122D().name())
                .append("</td></tr>\n");
        sb.append("<tr><td>Retention attestation</td><td>")
                .append(cov.getArticle123().name())
                .append("</td></tr>\n");
        sb.append("<tr><td>Biometric-match provenance</td><td>")
                .append(cov.getArticle124().name())
                .append("</td></tr>\n");
        sb.append("</table>\n");
    }

    private static boolean hasProducerInfo(CanonicalReport r) {
        return !r.getProducerId().isEmpty()
                || !r.getProducerDisplayName().isEmpty()
                || r.getProducerShardId() != 0
                || !r.getSourceName().isEmpty();
    }

    private static void renderProducer(StringBuilder sb, CanonicalReport r) {
        sb.append("<h2>Producer</h2>\n<table>\n");
        sb.append("<tr><th>Producer ID</th><td>")
                .append(escape(r.getProducerId()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Display name</th><td>")
                .append(escape(r.getProducerDisplayName()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Shard ID</th><td>")
                .append(r.getProducerShardId())
                .append("</td></tr>\n");
        sb.append("<tr><th>Source name</th><td>")
                .append(escape(r.getSourceName()))
                .append("</td></tr>\n");
        sb.append("</table>\n");
    }

    private static void renderEventManifest(StringBuilder sb, CanonicalReport r) {
        sb.append("<h2>Event manifest (")
                .append(r.getEventManifestCount())
                .append(")</h2>\n<table>\n");
        sb.append(
                "<tr><th>chain_seq</th><th>event_type</th><th>event_hash</th><th>hlc_utc</th>"
                        + "<th>signers</th></tr>\n");
        for (EventManifestEntry e : r.getEventManifestList()) {
            sb.append("<tr><td>")
                    .append(e.getChainSeq())
                    .append("</td><td>")
                    .append(e.getEventType().isEmpty() ? "—" : escape(e.getEventType()))
                    .append("</td><td class=\"hash\">")
                    .append(shortHex(e.getEventHash()))
                    .append("</td><td>")
                    .append(escape(e.getHlcUtc()))
                    .append("</td><td>")
                    .append(e.getSignerFingerprintsCount())
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderOversightReferences(StringBuilder sb, CanonicalReport r) {
        sb.append("<h2>Human oversight (")
                .append(r.getOversightReferencesCount())
                .append(")</h2>\n<table>\n");
        sb.append(
                "<tr><th>reviewer</th><th>action</th><th>referenced</th>"
                        + "<th>rationale</th></tr>\n");
        for (HumanOversightReference o : r.getOversightReferencesList()) {
            sb.append("<tr><td class=\"hash\">")
                    .append(escape(shortHexString(o.getReviewerFingerprint())))
                    .append("</td><td>")
                    .append(escape(o.getAction()))
                    .append("</td><td class=\"hash\">")
                    .append(shortHex(o.getReferencedEventHash()))
                    .append("</td><td>")
                    .append(escape(truncate(o.getRationale(), 80)))
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderAnomalies(StringBuilder sb, CanonicalReport r) {
        sb.append("<h2>Anomalies (").append(r.getAnomaliesCount()).append(")</h2>\n<table>\n");
        sb.append("<tr><th>Type</th><th>Tx ID</th><th>Field diffs</th><th>Event hash</th></tr>\n");
        for (Anomaly a : r.getAnomaliesList()) {
            sb.append("<tr><td>")
                    .append(a.getType().name())
                    .append("</td><td>")
                    .append(escape(a.getTxId()))
                    .append("</td><td>");
            for (var fd : a.getFieldDiffsList()) {
                sb.append(escape(fd.getFieldName()))
                        .append(": ")
                        .append(escape(fd.getCarveValue()))
                        .append(" → ")
                        .append(escape(fd.getSourceValue()))
                        .append("<br/>");
            }
            sb.append("</td><td class=\"hash\">")
                    .append(hex(a.getEventHash()))
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderTsaAnchors(StringBuilder sb, CanonicalReport r) {
        sb.append("<h2>TSA anchors (").append(r.getTsaAnchorsCount()).append(")</h2>\n<table>\n");
        sb.append("<tr><th>Provider</th><th>Anchor HLC</th><th>Chain head at anchor</th></tr>\n");
        for (TsaAnchor t : r.getTsaAnchorsList()) {
            sb.append("<tr><td>")
                    .append(escape(t.getTsaProvider()))
                    .append("</td><td>")
                    .append(t.getAnchorTimeHlc())
                    .append("</td><td class=\"hash\">")
                    .append(hex(t.getChainHeadAtAnchor()))
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderCryptoFooter(StringBuilder sb, CanonicalReport r) {
        sb.append("<h2>Cryptographic anchors</h2>\n<table>\n");
        sb.append("<tr><th>Chain root</th><td class=\"hash\">")
                .append(hex(r.getChainRoot()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Producer key fingerprint</th><td class=\"hash\">")
                .append(hex(r.getProducerKeyFingerprint()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Schema version</th><td>")
                .append(escape(r.getSchemaVersion()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Generated at HLC</th><td>")
                .append(r.getGeneratedAtHlc())
                .append("</td></tr>\n");
        sb.append("</table>\n");
        sb.append(
                "<p style=\"font-size:9pt;color:#555;margin-top:24pt;\">"
                        + "Cryptographic attestation embedded in the document head as JSON. Verify offline with"
                        + " <code>carvetrace verify &lt;file&gt;</code>.</p>\n");
    }

    private static String hex(ByteString b) {
        return HexFormat.of().formatHex(b.toByteArray());
    }

    private static String shortHex(ByteString b) {
        String full = hex(b);
        return full.length() > 16 ? full.substring(0, 16) + "…" : full;
    }

    private static String shortHexString(String hex) {
        if (hex == null) return "";
        return hex.length() > 16 ? hex.substring(0, 16) + "…" : hex;
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }

    private static String escape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
