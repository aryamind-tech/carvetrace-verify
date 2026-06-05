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
 * Markdown renderer for a {@link RenderedReport}. Plain human-readable layout, with the canonical
 * attestation envelope fenced between explicit delimiters at end-of-document so the verifier can
 * locate it without parsing arbitrary Markdown :
 *
 * <pre>
 *   [CARVETRACE-ATTESTATION-BEGIN]
 *   { ... envelope JSON ... }
 *   [CARVETRACE-ATTESTATION-END]
 * </pre>
 *
 * <p>Reproducibility : same {@link RenderedReport} → byte-identical bytes.
 */
public final class MarkdownReportRenderer {

    public static final String ATTESTATION_BEGIN = "[CARVETRACE-ATTESTATION-BEGIN]";
    public static final String ATTESTATION_END = "[CARVETRACE-ATTESTATION-END]";

    private MarkdownReportRenderer() {}

    public static byte[] render(RenderedReport rendered) {
        return renderText(rendered).getBytes(StandardCharsets.UTF_8);
    }

    public static String renderText(RenderedReport rendered) {
        CanonicalReport r = rendered.report();
        StringBuilder sb = new StringBuilder(4096);
        sb.append("# CarveTrace Reconciliation Report\n\n");
        // Phase A — explicit "secondary view" framing : per-decision evidence is the primary
        // regulator-facing artefact ; this reconciliation report is a posture summary.
        sb.append("> _Secondary view — chain-internal verification posture. The primary")
                .append(" regulator-facing artefact is the AI Evidence Coverage report")
                .append(" (per-decision bound pair)._\n\n");
        // CARVETRACE.LAW_INDEPENDENCE Phase D3 — display label normalizes the wire enum into
        // the shared user-facing vocab (VERIFIED / PARTIAL / GAP / TAMPERING_DETECTED), same
        // set the AI Evidence Coverage report uses.
        String display = overallDisplayLabel(r);
        sb.append("> ")
                .append(verdictGlyph(display))
                .append(" **")
                .append(display)
                .append("** — ")
                .append(verdictNarrative(r, display))
                .append("\n\n");

        // Layer 1 — executive view : value summary the prospect can read in 5 seconds.
        sb.append("**LAYER 1 · EXECUTIVE**\n\n");
        sb.append("## At a glance\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Period (UTC) | ")
                .append(
                        r.getPeriodFromUtc().isEmpty()
                                ? hlcToUtcOrDash(r.getPeriodFromHlc())
                                : r.getPeriodFromUtc())
                .append(" → ")
                .append(
                        r.getPeriodToUtc().isEmpty()
                                ? hlcToUtcOrDash(r.getPeriodToHlc())
                                : r.getPeriodToUtc())
                .append(" |\n");
        sb.append("| Events in chain | ").append(r.getEventsCount()).append(" |\n");
        // CARVETRACE.LAW_INDEPENDENCE Phase T (2026-06-04) — when no external source is
        // configured (the /reports HTTP flow today), the Source rows / Matched / Anomalies
        // tally is structurally zero. The label clarifies that "0/0/0" is the no-external-
        // comparison shape, not a "nothing happened" implication.
        long matched = r.getMatchedCount();
        long anomalies = r.getAnomaliesCount();
        long sourceRows = r.getSourceRowsCount();
        if (matched == 0L && anomalies == 0L && sourceRows == 0L) {
            sb.append(
                    "| External reconciliation | no external source provided —"
                            + " chain-internal verification only |\n\n");
        } else {
            sb.append("| Source rows | ").append(sourceRows).append(" |\n");
            sb.append("| Matched | ").append(matched).append(" |\n");
            sb.append("| Anomalies | ").append(anomalies).append(" |\n\n");
        }

        // Layer 2 — compliance / capability view : what was verified, capability-by-capability.
        sb.append("**LAYER 2 · WHAT WAS VERIFIED**\n\n");
        Article12Coverage cov = r.getArticle12Mapping();
        sb.append("## Capability coverage\n\n");
        sb.append("| Capability | Status |\n|---|---|\n");
        sb.append("| Chain emission | ").append(statusLabel(cov.getArticle121())).append(" |\n");
        sb.append("| Operator-session integrity | ")
                .append(statusLabel(cov.getArticle122A()))
                .append(" |\n");
        sb.append("| Reference-data provenance | ")
                .append(statusLabel(cov.getArticle122B()))
                .append(" |\n");
        sb.append("| AI decision recorded | ")
                .append(statusLabel(cov.getArticle122C()))
                .append(" |\n");
        sb.append("| Human-oversight recorded | ")
                .append(statusLabel(cov.getArticle122D()))
                .append(" |\n");
        sb.append("| Retention attestation | ")
                .append(statusLabel(cov.getArticle123()))
                .append(" |\n");
        sb.append("| Biometric-match provenance | ")
                .append(statusLabel(cov.getArticle124()))
                .append(" |\n\n");

        if (hasProducerInfo(r)) {
            sb.append("## Producer\n\n");
            sb.append("| Field | Value |\n|---|---|\n");
            sb.append("| Producer ID | `").append(r.getProducerId()).append("` |\n");
            sb.append("| Display name | ").append(r.getProducerDisplayName()).append(" |\n");
            sb.append("| Shard ID | ").append(r.getProducerShardId()).append(" |\n");
            sb.append("| Source name | `").append(r.getSourceName()).append("` |\n\n");
        }

        if (r.getEventManifestCount() > 0) {
            sb.append("## Event manifest (").append(r.getEventManifestCount()).append(")\n\n");
            sb.append(
                    "| chain_seq | event_type | event_hash | hlc_utc | signers |\n"
                            + "|---|---|---|---|---|\n");
            for (EventManifestEntry e : r.getEventManifestList()) {
                sb.append("| ")
                        .append(e.getChainSeq())
                        .append(" | ")
                        .append(e.getEventType().isEmpty() ? "—" : e.getEventType())
                        .append(" | `")
                        .append(shortHex(e.getEventHash()))
                        .append("` | ")
                        .append(e.getHlcUtc())
                        .append(" | ")
                        .append(e.getSignerFingerprintsCount())
                        .append(" |\n");
            }
            sb.append("\n");
        }

        if (r.getOversightReferencesCount() > 0) {
            sb.append("## Human oversight (")
                    .append(r.getOversightReferencesCount())
                    .append(")\n\n");
            sb.append("| reviewer | action | referenced | rationale |\n" + "|---|---|---|---|\n");
            for (HumanOversightReference o : r.getOversightReferencesList()) {
                sb.append("| `")
                        .append(shortHexString(o.getReviewerFingerprint()))
                        .append("` | ")
                        .append(o.getAction())
                        .append(" | `")
                        .append(shortHex(o.getReferencedEventHash()))
                        .append("` | ")
                        .append(truncate(o.getRationale(), 80))
                        .append(" |\n");
            }
            sb.append("\n");
        }

        if (r.getAnomaliesCount() > 0) {
            sb.append("## Anomalies (").append(r.getAnomaliesCount()).append(")\n\n");
            sb.append("| Type | Tx ID | Field diffs | Event hash |\n|---|---|---|---|\n");
            for (Anomaly a : r.getAnomaliesList()) {
                sb.append("| ")
                        .append(a.getType().name())
                        .append(" | `")
                        .append(a.getTxId())
                        .append("` | ");
                StringBuilder diffs = new StringBuilder();
                for (var fd : a.getFieldDiffsList()) {
                    if (diffs.length() > 0) diffs.append(" ; ");
                    diffs.append(fd.getFieldName())
                            .append(": ")
                            .append(fd.getCarveValue())
                            .append(" → ")
                            .append(fd.getSourceValue());
                }
                sb.append(diffs).append(" | `").append(hex(a.getEventHash())).append("` |\n");
            }
            sb.append("\n");
        }

        if (r.getTsaAnchorsCount() > 0) {
            sb.append("## TSA anchors (").append(r.getTsaAnchorsCount()).append(")\n\n");
            sb.append("| Provider | Anchor HLC | Chain head |\n|---|---|---|\n");
            for (TsaAnchor t : r.getTsaAnchorsList()) {
                sb.append("| ")
                        .append(t.getTsaProvider())
                        .append(" | ")
                        .append(t.getAnchorTimeHlc())
                        .append(" | `")
                        .append(hex(t.getChainHeadAtAnchor()))
                        .append("` |\n");
            }
            sb.append("\n");
        }

        // Layer 3 — cryptographic evidence : full hashes, HLC + UTC dual columns, attestation
        // envelope. The bytes a regulator's verifier cross-checks against.
        sb.append("**LAYER 3 · CRYPTOGRAPHIC EVIDENCE**\n\n");
        sb.append("## Cryptographic anchors\n\n");
        sb.append("| Anchor | Value |\n|---|---|\n");
        sb.append("| Chain root | `").append(hex(r.getChainRoot())).append("` |\n");
        sb.append("| Producer key fingerprint | `")
                .append(hex(r.getProducerKeyFingerprint()))
                .append("` |\n");
        sb.append("| Schema version | `").append(r.getSchemaVersion()).append("` |\n");
        sb.append("| Period from (HLC / UTC) | `")
                .append(r.getPeriodFromHlc())
                .append("` / ")
                .append(
                        r.getPeriodFromUtc().isEmpty()
                                ? hlcToUtcOrDash(r.getPeriodFromHlc())
                                : r.getPeriodFromUtc())
                .append(" |\n");
        sb.append("| Period to (HLC / UTC) | `")
                .append(r.getPeriodToHlc())
                .append("` / ")
                .append(
                        r.getPeriodToUtc().isEmpty()
                                ? hlcToUtcOrDash(r.getPeriodToHlc())
                                : r.getPeriodToUtc())
                .append(" |\n");
        sb.append("| Generated at (HLC / UTC) | `")
                .append(r.getGeneratedAtHlc())
                .append("` / ")
                .append(
                        r.getGeneratedAtUtc().isEmpty()
                                ? hlcToUtcOrDash(r.getGeneratedAtHlc())
                                : r.getGeneratedAtUtc())
                .append(" |\n\n");

        sb.append("## Cryptographic Attestation\n\n");
        sb.append("```\n").append(ATTESTATION_BEGIN).append("\n");
        sb.append(new String(AttestationEnvelope.toJson(rendered), StandardCharsets.UTF_8));
        sb.append(ATTESTATION_END).append("\n```\n\n");
        sb.append("Verify offline with `carvetrace verify <file>`.\n");
        return sb.toString();
    }

    private static String hex(ByteString b) {
        return HexFormat.of().formatHex(b.toByteArray());
    }

    private static String shortHex(ByteString b) {
        String full = hex(b);
        return full.length() > 16 ? full.substring(0, 16) + "…" : full;
    }

    /**
     * CARVETRACE.LAW_INDEPENDENCE Phase D2 — single status vocabulary across both report shapes.
     * FAILED → GAP because "presence-without-binding" reads identically to the regulator as a
     * coverage gap.
     */
    private static String statusLabel(Article12Coverage.ComplianceStatus s) {
        return switch (s) {
            case VERIFIED -> "VERIFIED";
            case FAILED -> "GAP";
            case NOT_OBSERVED -> "NOT_OBSERVED";
            case NOT_APPLICABLE -> "NOT_APPLICABLE";
            default -> "UNSPECIFIED";
        };
    }

    private static String verdictGlyph(String displayLabel) {
        return switch (displayLabel) {
            case "VERIFIED" -> "✓";
            case "PARTIAL" -> "△";
            case "GAP", "TAMPERING_DETECTED" -> "✗";
            default -> "⌀";
        };
    }

    private static String overallDisplayLabel(CanonicalReport r) {
        return switch (r.getVerdict()) {
            case VERIFIED -> "VERIFIED";
            case PASSED_WITH_GAPS -> countCovered(r.getArticle12Mapping()) == 0 ? "GAP" : "PARTIAL";
            case TAMPERING_DETECTED -> "TAMPERING_DETECTED";
            default -> "UNSPECIFIED";
        };
    }

    private static String verdictNarrative(CanonicalReport r, String displayLabel) {
        int covered = countCovered(r.getArticle12Mapping());
        int total = countTotal(r.getArticle12Mapping());
        String gapList = gapCapabilityList(r.getArticle12Mapping());
        return switch (displayLabel) {
            case "VERIFIED" ->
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
            case "GAP" ->
                    "no declared capability earned chain-resolved evidence on this chain"
                            + (gapList.isEmpty()
                                    ? "."
                                    : " ; all " + total + " gaps: " + gapList + ".");
            case "TAMPERING_DETECTED" ->
                    "tampering detected — investigate before relying on this evidence.";
            default -> "no verdict assigned ; check the producer's report build pipeline.";
        };
    }

    private static int countCovered(Article12Coverage c) {
        int n = 0;
        if (c.getArticle121() == Article12Coverage.ComplianceStatus.VERIFIED) n++;
        if (c.getArticle122A() == Article12Coverage.ComplianceStatus.VERIFIED) n++;
        if (c.getArticle122B() == Article12Coverage.ComplianceStatus.VERIFIED) n++;
        if (c.getArticle122C() == Article12Coverage.ComplianceStatus.VERIFIED) n++;
        if (c.getArticle122D() == Article12Coverage.ComplianceStatus.VERIFIED) n++;
        if (c.getArticle123() == Article12Coverage.ComplianceStatus.VERIFIED) n++;
        if (c.getArticle124() == Article12Coverage.ComplianceStatus.VERIFIED) n++;
        return n;
    }

    private static int countTotal(Article12Coverage c) {
        return 7;
    }

    private static String gapCapabilityList(Article12Coverage c) {
        java.util.List<String> gaps = new java.util.ArrayList<>();
        if (c.getArticle121() != Article12Coverage.ComplianceStatus.VERIFIED)
            gaps.add("chain emission");
        if (c.getArticle122A() != Article12Coverage.ComplianceStatus.VERIFIED)
            gaps.add("operator-session integrity");
        if (c.getArticle122B() != Article12Coverage.ComplianceStatus.VERIFIED)
            gaps.add("reference-data provenance");
        if (c.getArticle122C() != Article12Coverage.ComplianceStatus.VERIFIED)
            gaps.add("AI decision recorded");
        if (c.getArticle122D() != Article12Coverage.ComplianceStatus.VERIFIED)
            gaps.add("human-oversight recorded");
        if (c.getArticle123() != Article12Coverage.ComplianceStatus.VERIFIED)
            gaps.add("retention attestation");
        if (c.getArticle124() != Article12Coverage.ComplianceStatus.VERIFIED)
            gaps.add("biometric-match provenance");
        return String.join(", ", gaps);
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

    private static String shortHexString(String hex) {
        if (hex == null) return "";
        return hex.length() > 16 ? hex.substring(0, 16) + "…" : hex;
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }

    private static boolean hasProducerInfo(CanonicalReport r) {
        return !r.getProducerId().isEmpty()
                || !r.getProducerDisplayName().isEmpty()
                || r.getProducerShardId() != 0
                || !r.getSourceName().isEmpty();
    }
}
