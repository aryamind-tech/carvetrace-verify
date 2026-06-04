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
        sb.append("**Verdict:** `").append(r.getVerdict().name()).append("`\n\n");
        sb.append("## Summary\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Carve data source | `").append(r.getCarveDataSource()).append("` |\n");
        sb.append("| External source | `").append(r.getExternalSource()).append("` |\n");
        sb.append("| Source type | ").append(r.getSourceType()).append(" |\n");
        sb.append("| Period from HLC | ").append(r.getPeriodFromHlc()).append(" |\n");
        sb.append("| Period to HLC | ").append(r.getPeriodToHlc()).append(" |\n");
        if (!r.getPeriodFromUtc().isEmpty()) {
            sb.append("| Period from UTC | ").append(r.getPeriodFromUtc()).append(" |\n");
        }
        if (!r.getPeriodToUtc().isEmpty()) {
            sb.append("| Period to UTC | ").append(r.getPeriodToUtc()).append(" |\n");
        }
        if (!r.getGeneratedAtUtc().isEmpty()) {
            sb.append("| Generated at UTC | ").append(r.getGeneratedAtUtc()).append(" |\n");
        }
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

        sb.append("## Cryptographic anchors\n\n");
        sb.append("| Anchor | Value |\n|---|---|\n");
        sb.append("| Chain root | `").append(hex(r.getChainRoot())).append("` |\n");
        sb.append("| Producer key fingerprint | `")
                .append(hex(r.getProducerKeyFingerprint()))
                .append("` |\n");
        sb.append("| Schema version | `").append(r.getSchemaVersion()).append("` |\n");
        sb.append("| Generated at HLC | ").append(r.getGeneratedAtHlc()).append(" |\n\n");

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
