/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper.render;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

/**
 * JSON renderer for a {@link RenderedTamperReport}. Mirrors {@code JsonReportRenderer} : a
 * human-readable projection of the {@link TamperReport} fields plus the full raw report wire bytes
 * under {@code "_tamper_attestation_envelope_b64"} so the verifier can recompute hashes from the
 * exact same bytes the producer signed.
 *
 * <p>Reproducibility : same {@link RenderedTamperReport} → byte-identical output. We hand-write the
 * JSON to control whitespace exactly.
 */
public final class TamperReportJsonRenderer {

    public static final String ATTESTATION_KEY = "_tamper_attestation_envelope_b64";

    private TamperReportJsonRenderer() {}

    public static byte[] render(RenderedTamperReport rendered) {
        TamperReport r = rendered.report();
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(r.toByteArray());
        StringBuilder sb = new StringBuilder(2048);
        sb.append("{\n");
        sb.append("  \"tamper_report\": {\n");
        boolean first = true;
        first = appendStr(sb, first, "schema_version", r.getSchemaVersion());
        first = appendLong(sb, first, "generated_at_hlc", r.getGeneratedAtHlc());
        if (!r.getGeneratedAtUtc().isEmpty()) {
            first = appendStr(sb, first, "generated_at_utc", r.getGeneratedAtUtc());
        }
        first = appendStr(sb, first, "producer_id", r.getProducerId());
        if (!r.getProducerDisplayName().isEmpty()) {
            first = appendStr(sb, first, "producer_display_name", r.getProducerDisplayName());
        }
        if (r.getProducerShardId() != 0) {
            first = appendInt(sb, first, "producer_shard_id", r.getProducerShardId());
        }
        first =
                appendStr(
                        sb, first, "producer_key_fingerprint", hex(r.getProducerKeyFingerprint()));
        if (!r.getCarveDataSource().isEmpty()) {
            first = appendStr(sb, first, "carve_data_source", r.getCarveDataSource());
        }
        first = appendStr(sb, first, "type", r.getType().name());
        first = appendLong(sb, first, "first_divergence_seq", r.getFirstDivergenceSeq());
        first =
                appendStr(
                        sb,
                        first,
                        "first_divergence_event_hash",
                        hex(r.getFirstDivergenceEventHash()));
        first = appendStr(sb, first, "expected_parent_hash", hex(r.getExpectedParentHash()));
        first = appendStr(sb, first, "actual_parent_hash", hex(r.getActualParentHash()));
        first = appendStr(sb, first, "divergence_reason", r.getDivergenceReason());
        first = appendStr(sb, first, "axis_attribution", r.getAxisAttribution());
        if (r.hasPreDivergenceAnchor()) {
            first = appendAnchor(sb, first, "pre_divergence_anchor", r.getPreDivergenceAnchor());
        }
        if (r.hasPostDivergenceAnchor()) {
            first = appendAnchor(sb, first, "post_divergence_anchor", r.getPostDivergenceAnchor());
        }
        if (!r.getDetectionWindowUtc().isEmpty()) {
            first = appendStr(sb, first, "detection_window_utc", r.getDetectionWindowUtc());
        }
        first = appendLong(sb, first, "events_checked", r.getEventsChecked());
        first = appendLong(sb, first, "check_duration_ms", r.getCheckDurationMs());
        sb.append("\n  },\n");
        sb.append("  \"").append(ATTESTATION_KEY).append("\": \"").append(b64).append("\"\n");
        sb.append("}\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static boolean appendStr(StringBuilder sb, boolean first, String key, String value) {
        if (!first) sb.append(",\n");
        sb.append("    \"").append(key).append("\": ").append(quote(value));
        return false;
    }

    private static boolean appendLong(StringBuilder sb, boolean first, String key, long value) {
        if (!first) sb.append(",\n");
        sb.append("    \"").append(key).append("\": ").append(value);
        return false;
    }

    private static boolean appendInt(StringBuilder sb, boolean first, String key, int value) {
        if (!first) sb.append(",\n");
        sb.append("    \"").append(key).append("\": ").append(value);
        return false;
    }

    private static boolean appendAnchor(
            StringBuilder sb, boolean first, String key, TsaAnchor anchor) {
        if (!first) sb.append(",\n");
        sb.append("    \"").append(key).append("\": {");
        sb.append("\"anchor_time_hlc\": ").append(anchor.getAnchorTimeHlc()).append(", ");
        sb.append("\"tsa_provider\": ").append(quote(anchor.getTsaProvider())).append(", ");
        sb.append("\"chain_head_at_anchor\": ").append(quote(hex(anchor.getChainHeadAtAnchor())));
        sb.append("}");
        return false;
    }

    private static String hex(ByteString b) {
        return HexFormat.of().formatHex(b.toByteArray());
    }

    private static String quote(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
