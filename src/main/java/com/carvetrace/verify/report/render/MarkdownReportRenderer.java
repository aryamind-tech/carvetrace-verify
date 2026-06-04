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
        // CARVETRACE.LAW_INDEPENDENCE Phase D — verdict line carries a plain-language explanation
        // so the regulator reads what was proved rather than a bare ALLCAPS enum.
        sb.append("> ")
                .append(verdictGlyph(r.getVerdict()))
                .append(" **")
                .append(r.getVerdict().name())
                .append("** — ")
                .append(verdictNarrative(r.getVerdict()))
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
        sb.append("| Chain emission | ").append(cov.getArticle121().name()).append(" |\n");
        sb.append("| Operator-session integrity | ")
                .append(cov.getArticle122A().name())
                .append(" |\n");
        sb.append("| Reference-data provenance | ")
                .append(cov.getArticle122B().name())
                .append(" |\n");
        sb.append("| AI decision recorded | ").append(cov.getArticle122C().name()).append(" |\n");
        sb.append("| Human-oversight recorded | ")
                .append(cov.getArticle122D().name())
                .append(" |\n");
        sb.append("| Retention attestation | ").append(cov.getArticle123().name()).append(" |\n");
        sb.append("| Biometric-match provenance | ")
                .append(cov.getArticle124().name())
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

    private static String verdictGlyph(CanonicalReport.Verdict v) {
        return switch (v) {
            case VERIFIED -> "✓";
            case PASSED_WITH_GAPS -> "△";
            case TAMPERING_DETECTED -> "✗";
            default -> "⌀";
        };
    }

    private static String verdictNarrative(CanonicalReport.Verdict v) {
        return switch (v) {
            case VERIFIED ->
                    "every declared capability earned chain-resolved evidence on the period.";
            case PASSED_WITH_GAPS ->
                    "some capabilities flagged gaps that need operator attention. See the"
                            + " Capability coverage table below.";
            case TAMPERING_DETECTED ->
                    "tampering detected — investigate before relying on this evidence.";
            default -> "no verdict assigned ; check the producer's report build pipeline.";
        };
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
