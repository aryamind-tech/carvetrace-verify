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
        // Layer 1 — executive view (verdict + plain-language meaning + value summary)
        renderHeader(sb, r);
        renderAtAGlance(sb, r);
        renderRiskCallout(sb, r);
        // Layer 2 — compliance / capability view. CARVETRACE.LAW_INDEPENDENCE Phase D3 — the
        // per-decision dossier LEADS Layer 2 (the differentiator : cryptographic proof that a
        // human reviewed a specific AI decision, re-verifiable by anyone). The capability
        // summary demotes to a compact supporting block AFTER the dossier ; operational
        // aggregates + framework mapping follow.
        sb.append("<div class=\"eyebrow\">Layer 2 · What was verified</div>\n");
        renderRepresentativeDecisions(sb, r);
        renderCapabilitySummary(sb, r);
        renderOperationalAggregates(sb, r);
        renderFrameworkMapping(sb, r);
        // Layer 3 — technical view (cryptographic anchors + full hashes + verification)
        sb.append("<div class=\"eyebrow\">Layer 3 · Cryptographic evidence</div>\n");
        renderCryptographicIntegrity(sb, r);
        renderTemporalAttestationCoverage(sb, r);
        renderIndependentVerification(sb, r);
        renderFooter(sb, r);
        return sb.toString();
    }

    // Design tokens ported from carvetrace-site/src/styles/global.css.
    // Font stack uses Inter with system-ui fallbacks (the renderer doesn't ship Inter TTFs —
    // openhtmltopdf doesn't read woff2 ; embedding TTF is a separate polish iteration). The
    // structural typography / spacing / palette upgrade lands today ; PDFs without Inter installed
    // fall back to system-ui (Liberation Sans on Linux servers) which preserves the hierarchy
    // intent at the cost of letterform identity.
    private static String css() {
        return ""
                // -- reset / page --
                + "html, body { margin: 0; padding: 0; background: #ffffff; color: #18181b; }\n"
                + "body { font-family: 'Inter', system-ui, -apple-system, 'Segoe UI', Roboto,"
                + " sans-serif; font-size: 10.5pt; line-height: 1.55;"
                + " -webkit-font-smoothing: antialiased; }\n"
                + "main.carve-report { max-width: 720px; margin: 0 auto; padding: 32pt 28pt; }\n"
                // -- typography hierarchy --
                + "h1 { font-size: 22pt; margin: 0 0 6pt 0; font-weight: 600;"
                + " letter-spacing: -0.025em; line-height: 1.2; color: #18181b; }\n"
                + "h2 { font-size: 14pt; margin: 22pt 0 8pt 0; font-weight: 600;"
                + " letter-spacing: -0.01em; color: #18181b;"
                + " border-bottom: 1px solid #e4e4e7; padding-bottom: 4pt; }\n"
                + "h3 { font-size: 11pt; margin: 14pt 0 4pt 0; font-weight: 600;"
                + " color: #18181b; }\n"
                + "p { color: #52525b; margin: 0 0 6pt 0; }\n"
                + ".eyebrow { font-family: 'JetBrains Mono', ui-monospace, 'SF Mono', Menlo,"
                + " Consolas, monospace; font-size: 9pt; font-weight: 600; letter-spacing: 0.08em;"
                + " text-transform: uppercase; color: #15803d; margin-bottom: 4pt; }\n"
                // -- verdict pill (overall coverage) --
                + ".verdict { display: block; padding: 10pt 14pt; border-radius: 8px;"
                + " border: 1px solid #e4e4e7; margin: 10pt 0; font-size: 12pt;"
                + " font-weight: 600; }\n"
                + ".verdict.covered { background: #f0fdf4; color: #15803d;"
                + " border-color: #dcfce7; }\n"
                + ".verdict.partial { background: #fffbeb; color: #b45309;"
                + " border-color: #fef3c7; }\n"
                + ".verdict.gap { background: #fef2f2; color: #b91c1c;"
                + " border-color: #fecaca; }\n"
                // -- privacy badge (top-right of header) --
                + ".privacy-badge { display: inline-block; padding: 2pt 8pt;"
                + " border: 1px solid #e4e4e7; border-radius: 4px; font-size: 8.5pt;"
                + " font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase;"
                + " margin-left: 8pt; vertical-align: middle; color: #52525b;"
                + " background: #f4f4f5; }\n"
                + ".privacy-badge.auditor { color: #1d4ed8; background: #eff6ff;"
                + " border-color: #dbeafe; }\n"
                + ".privacy-badge.regulator { color: #6d28d9; background: #f5f3ff;"
                + " border-color: #ede9fe; }\n"
                + ".privacy-badge.public { color: #15803d; background: #f0fdf4;"
                + " border-color: #dcfce7; }\n"
                // -- risk callout (above operational summary when indicators present) --
                + ".risk-callout { padding: 14pt 16pt; border: 1px solid #fecaca;"
                + " border-left: 4px solid #b91c1c; background: #fef2f2; color: #7f1d1d;"
                + " margin: 14pt 0; border-radius: 6px; }\n"
                + ".risk-callout h2 { color: #b91c1c; border-bottom: none; margin: 0 0 4pt 0;"
                + " font-size: 12pt; padding-bottom: 0; }\n"
                + ".risk-callout .risk-item { margin: 4pt 0; }\n"
                // -- tables --
                + "table { border-collapse: collapse; width: 100%; margin: 8pt 0;"
                + " font-size: 9.5pt; }\n"
                + "td, th { padding: 6pt 10pt; border-bottom: 1px solid #e4e4e7;"
                + " text-align: left; vertical-align: top; }\n"
                + "th { background: #fafafa; font-weight: 600; color: #52525b;"
                + " font-size: 8.5pt; letter-spacing: 0.04em; text-transform: uppercase;"
                + " border-bottom: 1px solid #d4d4d8; }\n"
                + "table tr:last-child td { border-bottom: none; }\n"
                // -- code chips / hash spans --
                + ".hash, code { font-family: 'JetBrains Mono', ui-monospace, 'SF Mono', Menlo,"
                + " Consolas, monospace; font-size: 9pt; color: #52525b;"
                + " word-break: break-all; }\n"
                // -- independent-verification command block --
                + ".verify-block { padding: 12pt 14pt; border: 1px solid #e4e4e7;"
                + " background: #fafafa; border-radius: 6px;"
                + " font-family: 'JetBrains Mono', ui-monospace, 'SF Mono', Menlo, Consolas,"
                + " monospace; font-size: 9pt; color: #18181b; margin: 8pt 0;"
                + " white-space: pre-wrap; }\n"
                // -- verdict cell colors (article verdicts table) --
                + ".verdict-cell.COVERED { color: #15803d; font-weight: 600; }\n"
                + ".verdict-cell.PARTIAL { color: #b45309; font-weight: 600; }\n"
                + ".verdict-cell.GAP { color: #b91c1c; font-weight: 600; }\n"
                // ---- Phase D2 : per-decision dossier (the courtroom-evidence layout) ----
                + ".decisions-sampling { font-size: 9.5pt; color: #52525b; margin: 6pt 0 14pt 0;"
                + " font-style: italic; }\n"
                + ".decisions-empty { font-size: 10pt; color: #52525b; padding: 12pt;"
                + " background: #fafafa; border-left: 3px solid #d4d4d8; }\n"
                + ".dossier-card { border: 1px solid #e4e4e7; border-radius: 8px;"
                + " margin: 12pt 0; padding: 12pt 16pt; background: #ffffff; }\n"
                + ".dossier-card.dossier-exception { border-left: 4px solid #b45309;"
                + " background: #fffbeb; }\n"
                + ".dossier-card.dossier-gap { border-left: 4px solid #b91c1c;"
                + " background: #fef2f2; }\n"
                + ".dossier-card.dossier-verified { border-left: 4px solid #15803d; }\n"
                + ".dossier-card.dossier-oversight-standalone { border-left: 4px solid #6d28d9;"
                + " background: #f5f3ff; }\n"
                // -- header strip (chain_seq + ts + hash) --
                + ".dossier-header { display: block; font-size: 8.5pt; color: #52525b;"
                + " margin-bottom: 8pt; padding-bottom: 6pt;"
                + " border-bottom: 1px dashed #e4e4e7;"
                + " font-family: 'JetBrains Mono', ui-monospace, 'SF Mono', Menlo,"
                + " Consolas, monospace; }\n"
                + ".dossier-seq { font-weight: 700; color: #18181b; margin-right: 10pt;"
                + " letter-spacing: 0.04em; }\n"
                + ".dossier-time { margin-right: 10pt; }\n"
                + ".dossier-hash { color: #71717a; }\n"
                // -- 3-column pair body via table-row hack (openhtmltopdf doesn't do flexbox) --
                + ".dossier-pair { display: table; width: 100%; table-layout: fixed; }\n"
                + ".dossier-ai, .dossier-binding, .dossier-human {"
                + " display: table-cell; vertical-align: top; padding: 4pt 6pt; }\n"
                + ".dossier-ai { width: 38%; }\n"
                + ".dossier-binding { width: 24%; text-align: center;"
                + " padding: 8pt 4pt; }\n"
                + ".dossier-human { width: 38%; border-left: 1px solid #f4f4f5; }\n"
                + ".dossier-side-label { font-family: 'JetBrains Mono', ui-monospace,"
                + " 'SF Mono', Menlo, Consolas, monospace; font-size: 8pt; font-weight: 600;"
                + " letter-spacing: 0.08em; text-transform: uppercase; color: #71717a;"
                + " margin-bottom: 4pt; }\n"
                + ".dossier-actor { font-size: 10.5pt; font-weight: 600; color: #18181b;"
                + " word-break: break-word; }\n"
                + ".dossier-subject { font-size: 9pt; color: #52525b; margin-top: 2pt; }\n"
                + ".dossier-decision { font-size: 10pt; margin-top: 4pt; color: #18181b; }\n"
                + ".dossier-binding-label { font-family: 'JetBrains Mono', ui-monospace,"
                + " 'SF Mono', Menlo, Consolas, monospace; font-size: 9pt; font-weight: 700;"
                + " letter-spacing: 0.08em; text-transform: uppercase;"
                + " padding: 4pt 10pt; border-radius: 4px; display: inline-block; }\n"
                + ".dossier-exception .dossier-binding-label { background: #fde68a;"
                + " color: #92400e; }\n"
                + ".dossier-gap .dossier-binding-label { background: #fecaca;"
                + " color: #991b1b; }\n"
                + ".dossier-verified .dossier-binding-label { background: #bbf7d0;"
                + " color: #14532d; }\n"
                + ".dossier-oversight-standalone .dossier-binding-label { background: #ddd6fe;"
                + " color: #5b21b6; }\n"
                + ".dossier-binding-text { font-size: 8.5pt; color: #52525b; margin-top: 4pt;"
                + " font-style: italic; line-height: 1.35; }\n"
                + ".dossier-verdict { font-size: 11pt; font-weight: 700; color: #18181b;"
                + " text-transform: uppercase; letter-spacing: 0.04em; }\n"
                + ".dossier-reviewer { font-size: 9pt; color: #52525b; margin-top: 2pt;"
                + " font-family: 'JetBrains Mono', ui-monospace, 'SF Mono', Menlo,"
                + " Consolas, monospace; }\n"
                + ".dossier-when { font-size: 8.5pt; color: #71717a; margin-top: 2pt; }\n"
                + ".dossier-rationale { font-size: 9pt; color: #3f3f46; margin-top: 6pt;"
                + " border-left: 2px solid #e4e4e7; padding-left: 8pt; font-style: italic; }\n"
                + ".dossier-gap-text { font-size: 9pt; color: #52525b; line-height: 1.45; }\n"
                + ".value-sentence { font-size: 11.5pt; color: #18181b; line-height: 1.5;"
                + " margin: 12pt 0 18pt 0; padding: 12pt 16pt; border-left: 3px solid #15803d;"
                + " background: #f0fdf4; font-family: 'Iowan Old Style', 'Charter', 'Georgia',"
                + " serif; font-style: italic; }\n"
                + ".dossier-parity { font-size: 8.5pt; color: #52525b; margin-top: 3pt; }\n"
                + ".dossier-parity-label { display: inline-block; min-width: 36pt;"
                + " font-family: 'JetBrains Mono', ui-monospace, 'SF Mono', Menlo, Consolas,"
                + " monospace; font-size: 7.5pt; font-weight: 700; text-transform: uppercase;"
                + " letter-spacing: 0.06em; color: #71717a; }\n";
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
        String displayOverall = overall.isEmpty() ? "UNKNOWN" : overall;
        String css =
                switch (overall.toUpperCase(java.util.Locale.ROOT)) {
                    case "COVERED", "VERIFIED" -> "covered";
                    case "PARTIAL" -> "partial";
                    case "GAP", "FAILED" -> "gap";
                    default -> "partial";
                };
        // CARVETRACE.LAW_INDEPENDENCE Phase D — verdict pill leads with the verdict + a plain-
        // language explanation so the regulator opening the PDF reads what was proved, not a
        // bare ALLCAPS enum.
        sb.append("<div class=\"verdict ")
                .append(css)
                .append("\"><strong>")
                .append(escape(displayOverall))
                .append("</strong> — ")
                .append(escape(verdictNarrative(overall, r)))
                .append("</div>\n");
    }

    private static void renderAtAGlance(StringBuilder sb, AiEvidenceCoverageReport r) {
        sb.append("<div class=\"eyebrow\">Layer 1 · Executive</div>\n");
        // CARVETRACE.LAW_INDEPENDENCE Phase D2 — the value sentence. This is the differentiator
        // a regulator reads before any table : every decision row below carries cryptographic
        // proof of WHO reviewed it ; the proof is re-derivable without trusting CarveTrace.
        sb.append("<p class=\"value-sentence\">Every AI decision below carries cryptographic")
                .append(" proof of which human reviewed it — re-verifiable by anyone holding the")
                .append(" producer's public key, without trusting CarveTrace.</p>\n");
        sb.append("<h2>At a glance</h2>\n");
        sb.append("<table>\n");
        sb.append("<tr><th>Period (UTC)</th><td>")
                .append(escape(hlcToUtcOrDash(r.getPeriodFromHlc())))
                .append(" → ")
                .append(escape(hlcToUtcOrDash(r.getPeriodToHlc())))
                .append("</td></tr>\n");
        long decisions = r.hasOperationalSummary() ? r.getOperationalSummary().getTotalEvents() : 0;
        sb.append("<tr><th>Decisions in period</th><td>").append(decisions).append("</td></tr>\n");
        sb.append("<tr><th>Capabilities covered</th><td>")
                .append(r.getArticlesCoveredCount())
                .append(" / ")
                .append(r.getArticlesTotalCount())
                .append("</td></tr>\n");
        if (r.hasOperationalSummary()) {
            sb.append("<tr><th>Oversight coverage rate</th><td>")
                    .append(
                            formatPercent(
                                    r.getOperationalSummary().getOversightCoverageRate() * 100.0))
                    .append(" %</td></tr>\n");
        }
        sb.append("<tr><th>Producer ID</th><td>")
                .append(escape(r.getProducerId()))
                .append("</td></tr>\n");
        sb.append("</table>\n");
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

    /** Walk verdicts in display order, collect comma-joined capability labels for GAP/PARTIAL. */
    private static String gapCapabilityList(AiEvidenceCoverageReport r) {
        java.util.List<String> gaps = new java.util.ArrayList<>();
        for (ArticleVerdict v : r.getArticleVerdictsList()) {
            if ("COVERED".equals(v.getVerdict())) continue;
            gaps.add(CapabilityLabels.capabilityLabelFor(v.getArticleReference()));
        }
        return String.join(", ", gaps);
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
        // CARVETRACE.LAW_INDEPENDENCE Phase D — Layer 3 carries FULL hashes (no truncation)
        // alongside HLC + the matching UTC datetime derived at render time. Cross-checking
        // against raw/events.proto requires the full 32-byte hash.
        sb.append("<tr><th>Producer ID</th><td>")
                .append(escape(r.getProducerId()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Producer key fingerprint</th><td class=\"hash\">")
                .append(hex(r.getProducerKeyFingerprint()))
                .append("</td></tr>\n");
        if (r.hasAttestation()) {
            sb.append("<tr><th>Canonical hash</th><td class=\"hash\">")
                    .append(hex(r.getAttestation().getCanonicalHash()))
                    .append("</td></tr>\n");
            sb.append("<tr><th>Signature algorithm</th><td>")
                    .append(escape(r.getAttestation().getSignatureAlgorithm()))
                    .append("</td></tr>\n");
        }
        sb.append("<tr><th>Schema version</th><td>")
                .append(escape(r.getSchemaVersion()))
                .append("</td></tr>\n");
        sb.append("<tr><th>Period from (HLC / UTC)</th><td><code>")
                .append(r.getPeriodFromHlc())
                .append("</code> / ")
                .append(escape(hlcToUtcOrDash(r.getPeriodFromHlc())))
                .append("</td></tr>\n");
        sb.append("<tr><th>Period to (HLC / UTC)</th><td><code>")
                .append(r.getPeriodToHlc())
                .append("</code> / ")
                .append(escape(hlcToUtcOrDash(r.getPeriodToHlc())))
                .append("</td></tr>\n");
        sb.append("<tr><th>Generated at (HLC / UTC)</th><td><code>")
                .append(r.getGeneratedAtHlc())
                .append("</code> / ")
                .append(
                        escape(
                                r.getGeneratedAtUtc().isEmpty()
                                        ? hlcToUtcOrDash(r.getGeneratedAtHlc())
                                        : r.getGeneratedAtUtc()))
                .append("</td></tr>\n");
        if (!r.getGeneratedByOperatorPseudonym().isEmpty()) {
            sb.append("<tr><th>Generated by (operator pseudonym)</th><td class=\"hash\">")
                    .append(escape(r.getGeneratedByOperatorPseudonym()))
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

    /**
     * CARVETRACE.LAW_INDEPENDENCE Phase D3 — compact capability summary, demoted to support the
     * per-decision dossier above. Pre-D3 the 5-column "Capability / Verdict / Mechanism / Events /
     * Recommendation" grid led Layer 2 — a governance-platform commodity that buried our
     * differentiator (the cryptographically-bound per-decision proof). Post-D3 the dossier leads ;
     * this 3-column table follows as the supporting roll-up. The full Mechanism + Recommendation
     * columns move into a final "Per-capability detail" subsection BELOW so a regulator who needs
     * the mechanism string can find it without it competing with the decision-evidence headline.
     */
    private static void renderCapabilitySummary(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (r.getArticleVerdictsCount() == 0) return;
        sb.append("<h2>Capability summary</h2>\n");
        sb.append("<table class=\"capability-summary\">\n");
        sb.append("<tr><th>Capability</th><th>Verdict</th><th>Events</th></tr>\n");
        for (ArticleVerdict v : r.getArticleVerdictsList()) {
            sb.append("<tr><td>")
                    .append(escape(CapabilityLabels.capabilityLabelFor(v.getArticleReference())))
                    .append("</td><td class=\"verdict-cell ")
                    .append(escape(v.getVerdict()))
                    .append("\">")
                    .append(escape(v.getVerdict()))
                    .append("</td><td>")
                    .append(v.getEventsCount())
                    .append("</td></tr>\n");
        }
        sb.append("</table>\n");
        // Per-capability detail (mechanism + recommendation) — present for the regulator who
        // needs the mechanism string, but kept BELOW the compact summary so it doesn't compete
        // with the decision dossiers above.
        boolean anyDetail =
                r.getArticleVerdictsList().stream()
                        .anyMatch(
                                v ->
                                        (v.getMechanism() != null && !v.getMechanism().isEmpty())
                                                || (v.getRecommendation() != null
                                                        && !v.getRecommendation().isEmpty()));
        if (anyDetail) {
            sb.append("<h3>Per-capability detail</h3>\n<table>\n");
            sb.append("<tr><th>Capability</th><th>Mechanism</th><th>Recommendation</th></tr>\n");
            for (ArticleVerdict v : r.getArticleVerdictsList()) {
                sb.append("<tr><td>")
                        .append(
                                escape(
                                        CapabilityLabels.capabilityLabelFor(
                                                v.getArticleReference())))
                        .append("</td><td>")
                        .append(escape(v.getMechanism()))
                        .append("</td><td>")
                        .append(escape(v.getRecommendation()))
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
    }

    private static void renderOperationalAggregates(StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasOperationalSummary()) return;
        OperationalSummary os = r.getOperationalSummary();
        sb.append("<h2>Operational summary</h2>\n");
        sb.append("<h3>Decision counts</h3>\n");
        sb.append("<p>Total events : ").append(os.getTotalEvents()).append("</p>\n");
        if (os.getCountsByEventTypeCount() > 0) {
            // Resolve hex schema_hash → human-readable label via the shared classifier at render
            // time. The signed proto still stores the hex (it's the authoritative wire form) ;
            // this is a presentation decoration that keeps the auditor's PDF aligned with how the
            // dashboard, /chain/stats, and the report path describe the same dimension.
            sb.append("<table>\n<tr><th>Event type</th><th>Count</th></tr>\n");
            for (OperationalSummary.EventTypeCount c : os.getCountsByEventTypeList()) {
                String label = RenderDecorations.eventTypeLabel(c.getEventType());
                String displayClass = label.equals(c.getEventType()) ? " class=\"hash\"" : "";
                String display =
                        label.equals(c.getEventType()) ? shortHexString(c.getEventType()) : label;
                sb.append("<tr><td")
                        .append(displayClass)
                        .append(">")
                        .append(escape(display))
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
                // AiInferenceEventDecoder fills model_version with hex(model_version_hash) when
                // the producer didn't emit a semver — that's a 64-char hex string that adds noise
                // to an auditor-facing table. Surface "—" instead ; the canonical hash stays in
                // the signed proto for verifiability.
                String version = m.getModelVersion();
                String displayVersion = RenderDecorations.modelVersionOrDash(version);
                sb.append("<tr><td>")
                        .append(escape(m.getModelId()))
                        .append("</td><td>")
                        .append(escape(displayVersion))
                        .append("</td><td>")
                        .append(m.getEventCount())
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        // Filter the sentinel "undecoded_schema_hash=..." rows emitted by RawPayloadFallbackDecoder
        // for event types that don't have a registered outcome-extractor (dataset, bias, retention,
        // session, etc.). These events don't HAVE a decision outcome — surfacing the sentinel in a
        // "Decision outcomes" table reads as debug noise. Skip them ; if every entry is a sentinel,
        // the section is omitted entirely.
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

    // ------------------------------------------------------------------
    // Representative Decisions
    // ------------------------------------------------------------------

    private static void renderRepresentativeDecisions(
            StringBuilder sb, AiEvidenceCoverageReport r) {
        if (!r.hasRepresentativeSample()) return;
        RepresentativeSample rs = r.getRepresentativeSample();
        if (rs.getSamplesCount() == 0) return;

        // CARVETRACE.LAW_INDEPENDENCE Phase D2 — per-decision dossier layout. The UNIT is the
        // AI decision paired with its bound human-oversight. The binding ribbon between them is
        // the visual hero : cryptographic proof that a specific human reviewed THIS specific
        // decision, re-verifiable by anyone holding the producer's public key without
        // trusting CarveTrace.

        // Sampling honesty : count by shape for the disclosure line. NOT_A_DECISION rows are
        // skipped (infrastructure events don't belong in a per-decision section).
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

        sb.append("<h2>Decisions reviewed</h2>\n");
        sb.append("<p class=\"decisions-sampling\">Sampling strategy : <strong>")
                .append(escape(rs.getSamplingStrategy()))
                .append("</strong> — showing ");
        if (exceptions > 0 || gaps > 0) {
            sb.append("<strong>all ")
                    .append(exceptions)
                    .append(" override/escalate and ")
                    .append(gaps)
                    .append(" gap")
                    .append(gaps == 1 ? "" : "s")
                    .append("</strong> + ");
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
        sb.append(").</p>\n");

        if (exceptions + gaps + routine + oversightStandalone == 0) {
            sb.append(
                    "<p class=\"decisions-empty\">No AI decisions sampled in this period — the"
                            + " chain contains only infrastructure events. See the operational"
                            + " summary above for the activity that DID occur.</p>\n");
        }

        for (RepresentativeSample.SampleDecision d : rs.getSamplesList()) {
            DossierShape shape = classifyDossier(d);
            if (shape == DossierShape.NOT_A_DECISION) continue;
            renderDossierCard(sb, d, shape);
        }
    }

    /**
     * The four shapes a Representative Decisions row can take. Distinguished here once so the
     * sampling-honesty header and the per-card rendering stay in lockstep.
     */
    private enum DossierShape {
        EXCEPTION_OVERRIDE_OR_ESCALATE,
        GAP_NO_OVERSIGHT,
        ROUTINE_APPROVAL,
        OVERSIGHT_STANDALONE,
        /**
         * Infrastructure event (model registration / dataset reference / retention declaration /
         * bias monitoring / session lifecycle / undecoded). Not an AI decision — the dossier
         * section skips these rows entirely.
         */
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

    private static void renderDossierCard(
            StringBuilder sb, RepresentativeSample.SampleDecision d, DossierShape shape) {
        String shapeClass =
                switch (shape) {
                    case EXCEPTION_OVERRIDE_OR_ESCALATE -> "dossier-exception";
                    case GAP_NO_OVERSIGHT -> "dossier-gap";
                    case ROUTINE_APPROVAL -> "dossier-verified";
                    case OVERSIGHT_STANDALONE -> "dossier-oversight-standalone";
                    case NOT_A_DECISION ->
                            throw new IllegalStateException(
                                    "NOT_A_DECISION rows MUST be filtered before reaching the"
                                            + " card renderer");
                };
        sb.append("<div class=\"dossier-card ").append(shapeClass).append("\">\n");

        // Header strip : chain_seq + timestamp + event-hash chip
        sb.append("<div class=\"dossier-header\">\n");
        sb.append("<span class=\"dossier-seq\">#").append(d.getChainSeq()).append("</span>\n");
        sb.append("<span class=\"dossier-time\">")
                .append(escape(d.getTimestampIso()))
                .append("</span>\n");
        sb.append("<span class=\"dossier-hash\">event ")
                .append(shortHex(d.getEventHash()))
                .append("</span>\n");
        sb.append("</div>\n");

        // Pair body : AI on left, binding-ribbon middle, human on right
        sb.append("<div class=\"dossier-pair\">\n");
        renderAiSide(sb, d);
        renderBindingRibbon(sb, d, shape);
        renderHumanSide(sb, d, shape);
        sb.append("</div>\n");

        sb.append("</div>\n");
    }

    private static void renderAiSide(StringBuilder sb, RepresentativeSample.SampleDecision d) {
        sb.append("<div class=\"dossier-ai\">\n");
        sb.append("<div class=\"dossier-side-label\">AI decision</div>\n");
        sb.append("<div class=\"dossier-actor\">")
                .append(
                        escape(
                                RenderDecorations.actorDisplay(
                                        d.getActor().getId(),
                                        d.getActor().getVersion(),
                                        d.getActor().getType())))
                .append("</div>\n");
        // Subject row — clean "—" when unknown / empty. The subjectDisplay already includes
        // the type-vs-pseudonym shape ; no need for an extra "subject " prefix that would echo
        // a literal "subject" type ("subject pseudo-cv1" not "subject subject / pseudo-cv1").
        String subjectDisplay =
                RenderDecorations.subjectDisplay(
                        d.getSubject().getType(), d.getSubject().getPseudonymizedId());
        sb.append("<div class=\"dossier-subject\">")
                .append(escape(subjectDisplay))
                .append("</div>\n");
        // Decision + confidence — NaN handled via decisionDisplay → "(conf —)"
        sb.append("<div class=\"dossier-decision\">")
                .append(
                        escape(
                                RenderDecorations.decisionDisplay(
                                        d.getDecision().getSelectedOption(),
                                        d.getDecision().getConfidence())))
                .append("</div>\n");
        // CARVETRACE.LAW_INDEPENDENCE Phase A — InferTrust-parity chips. Each chip is rendered
        // ONLY when the underlying signed-payload field is populated ; empty fields don't
        // produce a phantom row. The full hashes appear in Layer 3 (Cryptographic Integrity
        // Verification) ; here we show short prefixes so the regulator can spot-check.
        renderParityChip(sb, "model", d.getReferences().getModelArtifactHash());
        renderParityChip(sb, "input", d.getReferences().getDatasetHash());
        renderParityChip(sb, "policy", d.getReferences().getPolicyVersion());
        sb.append("</div>\n");
    }

    /**
     * Render a small monospace chip on the AI side of the dossier surfacing one of the three
     * InferTrust-parity hashes (model_artifact_hash / input_blob_hash / policy_hash). No-op when
     * the field is empty — the renderer never fabricates a hash that isn't on the signed payload.
     */
    private static void renderParityChip(StringBuilder sb, String label, String hashHex) {
        if (hashHex == null || hashHex.isEmpty()) return;
        String shortHex = hashHex.length() > 16 ? hashHex.substring(0, 16) + "…" : hashHex;
        sb.append("<div class=\"dossier-parity\"><span class=\"dossier-parity-label\">")
                .append(escape(label))
                .append("</span> <code class=\"hash\">")
                .append(escape(shortHex))
                .append("</code></div>\n");
    }

    private static void renderBindingRibbon(
            StringBuilder sb, RepresentativeSample.SampleDecision d, DossierShape shape) {
        String ribbonText =
                switch (shape) {
                    case EXCEPTION_OVERRIDE_OR_ESCALATE, ROUTINE_APPROVAL ->
                            "cryptographically bound";
                    case GAP_NO_OVERSIGHT -> "no human oversight bound";
                    case OVERSIGHT_STANDALONE -> "bound to an inference outside the sample window";
                    case NOT_A_DECISION ->
                            throw new IllegalStateException(
                                    "NOT_A_DECISION rows MUST be filtered before reaching the"
                                            + " ribbon renderer");
                };
        String ribbonLabel =
                switch (shape) {
                    case EXCEPTION_OVERRIDE_OR_ESCALATE -> "override reviewed";
                    case ROUTINE_APPROVAL -> "approved";
                    case GAP_NO_OVERSIGHT -> "GAP";
                    case OVERSIGHT_STANDALONE -> "review";
                    case NOT_A_DECISION ->
                            throw new IllegalStateException(
                                    "NOT_A_DECISION rows MUST be filtered before reaching the"
                                            + " ribbon renderer");
                };
        sb.append("<div class=\"dossier-binding\">\n");
        sb.append("<div class=\"dossier-binding-label\">")
                .append(escape(ribbonLabel))
                .append("</div>\n");
        sb.append("<div class=\"dossier-binding-text\">")
                .append(escape(ribbonText))
                .append("</div>\n");
        sb.append("</div>\n");
    }

    private static void renderHumanSide(
            StringBuilder sb, RepresentativeSample.SampleDecision d, DossierShape shape) {
        sb.append("<div class=\"dossier-human\">\n");
        sb.append("<div class=\"dossier-side-label\">Human oversight</div>\n");
        if (shape == DossierShape.GAP_NO_OVERSIGHT) {
            sb.append("<div class=\"dossier-gap-text\">No oversight event references this")
                    .append(" decision on the chain. Re-derive via")
                    .append(" <code>verify_oversight_binding</code> against the bundle's")
                    .append(" <code>raw/events.proto</code> to confirm.</div>\n");
        } else if (d.hasOversight()) {
            String action = d.getOversight().getAction();
            sb.append("<div class=\"dossier-verdict\">")
                    .append(escape(action == null || action.isEmpty() ? "—" : action))
                    .append("</div>\n");
            sb.append("<div class=\"dossier-reviewer\">by reviewer ")
                    .append(escape(shortHexString(d.getOversight().getReviewerPseudonym())))
                    .append("</div>\n");
            String ts = d.getOversight().getTimestampIso();
            if (ts != null && !ts.isEmpty()) {
                sb.append("<div class=\"dossier-when\">at ").append(escape(ts)).append("</div>\n");
            }
            String rationale = d.getOversight().getRationale();
            if (rationale != null && !rationale.isEmpty()) {
                sb.append("<div class=\"dossier-rationale\">“")
                        .append(escape(truncate(rationale, 200)))
                        .append("”</div>\n");
            }
        } else if (shape == DossierShape.OVERSIGHT_STANDALONE) {
            sb.append("<div class=\"dossier-gap-text\">Standalone oversight event — the bound")
                    .append(" inference is outside the sampled window. The event hash above is")
                    .append(" re-verifiable against the producer's chain regardless.</div>\n");
        } else {
            sb.append("<div class=\"dossier-gap-text\">—</div>\n");
        }
        sb.append("</div>\n");
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "…" : s;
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
            sb.append("<h3>Capability coverage</h3>\n<table>\n");
            sb.append("<tr><th>Capability</th><th>Events</th></tr>\n");
            for (int i = 0; i < a12.getSubsectionsCoveredCount(); i++) {
                sb.append("<tr><td>")
                        .append(
                                escape(
                                        CapabilityLabels.capabilityLabelFor(
                                                a12.getSubsectionsCovered(i))))
                        .append("</td><td>")
                        .append(
                                i < a12.getEventsPerSubsectionCount()
                                        ? a12.getEventsPerSubsection(i)
                                        : 0)
                        .append("</td></tr>\n");
            }
            sb.append("</table>\n");
        }
        // EU AI Act Article 14 (human oversight) — first-class binding-gated coverage
        // (Piece 3, 2026-06-03). Distinct from Article 12 because each subsection's
        // claim is BACKED by 32-byte chain hashes of HumanOversightEvents that the
        // OversightBindingVerifier (Piece 1) has confirmed are bound to an
        // ai.inference event. The renderer surfaces the evidence hashes inline so
        // the prospect can spot-check any claim via the existing WASM
        // verify_oversight_binding entry point.
        if (fm.hasArticle14()
                && (fm.getArticle14().getSubsectionsCoveredCount() > 0
                        || fm.getArticle14().getUnboundOversightCount() > 0)) {
            FrameworkMapping.Article14Mapping a14 = fm.getArticle14();
            sb.append("<h3>Human-oversight verified (in-depth)</h3>\n");
            sb.append(
                    "<p style=\"font-size:9pt;color:#555;\">Each covered subsection is"
                            + " backed by the listed oversight event hashes. Spot-check any"
                            + " claim by running <code>verify_oversight_binding</code> on the"
                            + " bundle's <code>raw/events.proto</code> — the binding is"
                            + " re-derivable in your browser, not asserted.</p>\n");
            if (a14.getSubsectionsCoveredCount() > 0) {
                sb.append("<table>\n");
                sb.append(
                        "<tr><th>Subsection</th><th>Bound events</th>"
                                + "<th>Oversight event hashes (truncated)</th></tr>\n");
                for (int i = 0; i < a14.getSubsectionsCoveredCount(); i++) {
                    sb.append("<tr><td>")
                            .append(escape(a14.getSubsectionsCovered(i)))
                            .append("</td><td>")
                            .append(
                                    i < a14.getEventsPerSubsectionCount()
                                            ? a14.getEventsPerSubsection(i)
                                            : 0)
                            .append("</td><td>");
                    if (i < a14.getPerSubsectionEvidenceCount()) {
                        FrameworkMapping.Article14Mapping.SubsectionEvidence ev =
                                a14.getPerSubsectionEvidence(i);
                        StringBuilder hashes = new StringBuilder();
                        for (int j = 0; j < ev.getOversightEventHashesCount(); j++) {
                            if (j > 0) hashes.append(", ");
                            byte[] h = ev.getOversightEventHashes(j).toByteArray();
                            hashes.append(toHexPrefix(h, 8));
                        }
                        sb.append("<code style=\"font-size:9pt;\">")
                                .append(escape(hashes.toString()))
                                .append("</code>");
                    }
                    sb.append("</td></tr>\n");
                }
                sb.append("</table>\n");
            }
            if (a14.getUnboundOversightCount() > 0) {
                sb.append("<p style=\"color:#a00;\"><b>")
                        .append(a14.getUnboundOversightCount())
                        .append("</b> oversight event(s) on this chain are UNBOUND")
                        .append(
                                " (empty / dangling / wrong-type referent) and are"
                                        + " reported as gaps, not coverage. Presence of an")
                        .append(
                                " oversight event alone is necessary but not sufficient"
                                        + " for human-oversight verification.</p>\n");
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
                        + " with the chain-root recomputation ; (4) every human-oversight event hash"
                        + " listed under Framework Mapping is independently re-derivable as bound to an"
                        + " ai.inference event via the WASM <code>verify_oversight_binding</code>"
                        + " entry point on the bundle's <code>raw/events.proto</code> — human-oversight"
                        + " verification is checkable, not asserted.</p>\n");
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

    /**
     * Hex-encode the first {@code prefixBytes} bytes followed by an ellipsis. Lets the Article 14
     * evidence table show short, scannable hashes the prospect can spot-check against the WASM
     * verifier output without flooding the table.
     */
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
