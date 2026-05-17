/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper.render;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.carvetrace.protocol.tamper.proto.TamperType;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

/**
 * HTML renderer for a {@link RenderedTamperReport}. Mirrors {@code HtmlReportRenderer} on the
 * report side : self-contained XHTML, embedded attestation as a non-rendered {@code <script>}
 * carrying base64(TamperReport.toByteArray()).
 *
 * <p>Reproducibility : same {@link RenderedTamperReport} → byte-identical bytes.
 */
public final class TamperReportHtmlRenderer {

    /** MIME-style discriminator for the embedded tamper attestation tag / PDF attachment. */
    public static final String MIME_TYPE = "application/x-carvetrace-tamper-attestation+json";

    /** Name of the embedded file inside PDF outputs. */
    public static final String PDF_ATTACHMENT_NAME = "carvetrace-tamper-attestation.json";

    private TamperReportHtmlRenderer() {}

    public static byte[] render(RenderedTamperReport rendered) {
        return renderXhtml(rendered).getBytes(StandardCharsets.UTF_8);
    }

    /** Exposed so {@link TamperReportPdfRenderer} can reuse the XHTML body. */
    public static String renderXhtml(RenderedTamperReport rendered) {
        TamperReport r = rendered.report();
        String body = renderBody(r);
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(r.toByteArray());
        StringBuilder sb = new StringBuilder(8192);
        sb.append("<!DOCTYPE html>\n");
        sb.append("<html lang=\"en\" xmlns=\"http://www.w3.org/1999/xhtml\">\n");
        sb.append("<head>\n");
        sb.append("<meta charset=\"utf-8\"/>\n");
        sb.append("<title>CarveTrace Tamper Report</title>\n");
        sb.append("<style>\n").append(css()).append("</style>\n");
        sb.append("<script type=\"")
                .append(MIME_TYPE)
                .append("\" id=\"carvetrace-tamper-attestation\">\n");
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
     * TamperReportPdfRenderer} so HTML + PDF stay in lock-step.
     */
    public static String renderBody(TamperReport r) {
        StringBuilder sb = new StringBuilder(4096);
        renderHeader(sb, r);
        renderProducer(sb, r);
        renderDivergence(sb, r);
        renderTemporalBounds(sb, r);
        renderScope(sb, r);
        renderFooter(sb, r);
        return sb.toString();
    }

    private static String css() {
        return "html, body { margin: 0; padding: 0; background: #ffffff; color: #1a1a1a; }\n"
                + "body { font-family: 'Georgia', serif; font-size: 11pt; line-height: 1.45; }\n"
                + "main.carve-report { max-width: 720px; margin: 0 auto; padding: 24pt; }\n"
                + "h1 { font-size: 18pt; margin: 0 0 4pt 0; font-weight: normal; }\n"
                + "h2 { font-size: 13pt; margin: 18pt 0 6pt 0; font-weight: bold;"
                + " border-bottom: 1px solid #1a1a1a; padding-bottom: 2pt; }\n"
                + ".verdict { padding: 8pt 12pt; border: 2px solid #c5221f; color: #c5221f;"
                + " margin: 8pt 0; font-size: 12pt; font-weight: bold; }\n"
                + ".tamper-type { font-size: 11pt; color: #1a1a1a; margin: 4pt 0 12pt 0; }\n"
                + "table { border-collapse: collapse; width: 100%; margin: 8pt 0;"
                + " font-family: 'Menlo', 'Consolas', monospace; font-size: 10pt; }\n"
                + "td, th { padding: 4pt 8pt; border: 1px solid #c0c0c0; text-align: left;"
                + " vertical-align: top; }\n"
                + "th { background: #f3f3f3; font-weight: bold; }\n"
                + ".hash { font-family: 'Menlo', 'Consolas', monospace; font-size: 9pt;"
                + " word-break: break-all; }\n";
    }

    private static void renderHeader(StringBuilder sb, TamperReport r) {
        sb.append("<h1>CarveTrace Tamper Report</h1>\n");
        sb.append("<div class=\"verdict\">TAMPERING_DETECTED</div>\n");
        sb.append("<div class=\"tamper-type\">Type : ")
                .append(escape(humaniseTamperType(r.getType())))
                .append("</div>\n");
    }

    private static void renderProducer(StringBuilder sb, TamperReport r) {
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
        sb.append("<tr><th>Key fingerprint</th><td class=\"hash\">")
                .append(hex(r.getProducerKeyFingerprint()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Carve data source</th><td>")
                .append(escape(r.getCarveDataSource()))
                .append("</td></tr>\n");
        sb.append("</table>\n");
    }

    private static void renderDivergence(StringBuilder sb, TamperReport r) {
        sb.append("<h2>Divergence</h2>\n<table>\n");
        sb.append("<tr><th>First divergence seq</th><td>")
                .append(r.getFirstDivergenceSeq())
                .append("</td></tr>\n");
        sb.append("<tr><th>Event hash</th><td class=\"hash\">")
                .append(shortHex(r.getFirstDivergenceEventHash()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Expected parent_hash</th><td class=\"hash\">")
                .append(shortHex(r.getExpectedParentHash()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Actual parent_hash</th><td class=\"hash\">")
                .append(shortHex(r.getActualParentHash()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Reason</th><td>")
                .append(escape(r.getDivergenceReason()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Axis</th><td>")
                .append(escape(r.getAxisAttribution()))
                .append("</td></tr>\n");
        sb.append("</table>\n");
    }

    private static void renderTemporalBounds(StringBuilder sb, TamperReport r) {
        sb.append("<h2>Temporal bounds</h2>\n<table>\n");
        sb.append("<tr><th>Detection window (UTC)</th><td>")
                .append(escape(r.getDetectionWindowUtc()))
                .append("</td></tr>\n");
        if (r.hasPreDivergenceAnchor()) {
            TsaAnchor pre = r.getPreDivergenceAnchor();
            sb.append("<tr><th>Pre-divergence anchor (HLC)</th><td>")
                    .append(pre.getAnchorTimeHlc())
                    .append(" <span class=\"hash\">(")
                    .append(escape(pre.getTsaProvider()))
                    .append(")</span></td></tr>\n");
        }
        if (r.hasPostDivergenceAnchor()) {
            TsaAnchor post = r.getPostDivergenceAnchor();
            sb.append("<tr><th>Post-divergence anchor (HLC)</th><td>")
                    .append(post.getAnchorTimeHlc())
                    .append(" <span class=\"hash\">(")
                    .append(escape(post.getTsaProvider()))
                    .append(")</span></td></tr>\n");
        }
        sb.append("</table>\n");
    }

    private static void renderScope(StringBuilder sb, TamperReport r) {
        sb.append("<h2>Scope</h2>\n<table>\n");
        sb.append("<tr><th>Events checked</th><td>")
                .append(r.getEventsChecked())
                .append("</td></tr>\n");
        sb.append("<tr><th>Check duration (ms)</th><td>")
                .append(r.getCheckDurationMs())
                .append("</td></tr>\n");
        sb.append("<tr><th>Generated at HLC</th><td>")
                .append(r.getGeneratedAtHlc())
                .append("</td></tr>\n");
        if (!r.getGeneratedAtUtc().isEmpty()) {
            sb.append("<tr><th>Generated at UTC</th><td>")
                    .append(escape(r.getGeneratedAtUtc()))
                    .append("</td></tr>\n");
        }
        sb.append("<tr><th>Schema version</th><td>")
                .append(escape(r.getSchemaVersion()))
                .append("</td></tr>\n");
        sb.append("</table>\n");
    }

    private static void renderFooter(StringBuilder sb, TamperReport r) {
        sb.append(
                "<p style=\"font-size:9pt;color:#555;margin-top:24pt;\">"
                        + "Cryptographic attestation embedded in the document head as"
                        + " base64-encoded TamperReport proto bytes. Verify offline with"
                        + " <code>carvetrace verify &lt;file&gt;</code>.</p>\n");
    }

    /**
     * Humanise a {@link TamperType} enum into a readable string : e.g. {@code
     * TAMPER_CHAIN_LINK_BROKEN} → {@code "Chain link broken"}.
     */
    static String humaniseTamperType(TamperType t) {
        String name = t.name();
        if (name.startsWith("TAMPER_")) {
            name = name.substring("TAMPER_".length());
        }
        name = name.replace('_', ' ').toLowerCase();
        if (name.isEmpty()) return "";
        return Character.toUpperCase(name.charAt(0)) + name.substring(1);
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
