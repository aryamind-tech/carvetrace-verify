/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.protocol.report.proto.HumanOversightReference;
import com.google.protobuf.ByteString;
import com.google.protobuf.util.JsonFormat;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

/**
 * JSON renderer for a {@link RenderedReport}. Wraps a human-readable proto-to-JSON projection of
 * the {@link com.carvetrace.protocol.report.proto.CanonicalReport} alongside the raw attestation
 * envelope (under {@code "_attestation_envelope"}) so the verifier has both human- legible content
 * + canonical bytes to recompute hashes from.
 *
 * <p>Reproducibility : same {@link RenderedReport} → byte-identical output. Achieved by using
 * {@link JsonFormat.Printer#omittingInsignificantWhitespace()} (no pretty-print to avoid formatting
 * drift) and a stable field-name ordering driven by the proto3 deterministic encoding the envelope
 * already pins.
 *
 * <p>v0.1.2 additive keys ({@code producer}, {@code period_utc}, {@code event_manifest}, {@code
 * oversight_references}) appear at the top level only when their source proto fields are populated
 * — keeping byte-identical output for v0.1.1 reports (all defaults).
 */
public final class JsonReportRenderer {

    private JsonReportRenderer() {}

    public static byte[] render(RenderedReport rendered) {
        try {
            CanonicalReport r = rendered.report();
            String reportJson =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(r);
            String attJson =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(rendered.attestation());
            String envelopeB64 =
                    Base64.getEncoder()
                            .withoutPadding()
                            .encodeToString(AttestationEnvelope.toJson(rendered));
            StringBuilder sb = new StringBuilder(reportJson.length() + attJson.length() + 512);
            sb.append("{\"canonical_report\":").append(reportJson);
            sb.append(",\"attestation\":").append(attJson);
            if (hasProducerInfo(r)) {
                sb.append(",\"producer\":").append(producerJson(r));
            }
            if (hasPeriodUtc(r)) {
                sb.append(",\"period_utc\":").append(periodUtcJson(r));
            }
            if (r.getEventManifestCount() > 0) {
                sb.append(",\"event_manifest\":").append(eventManifestJson(r));
            }
            if (r.getOversightReferencesCount() > 0) {
                sb.append(",\"oversight_references\":").append(oversightReferencesJson(r));
            }
            sb.append(",\"_attestation_envelope_b64\":\"").append(envelopeB64).append("\"}");
            return sb.toString().getBytes(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("JSON rendering failed: " + e.getMessage(), e);
        }
    }

    private static boolean hasProducerInfo(CanonicalReport r) {
        return !r.getProducerId().isEmpty()
                || !r.getProducerDisplayName().isEmpty()
                || r.getProducerShardId() != 0
                || !r.getSourceName().isEmpty();
    }

    private static boolean hasPeriodUtc(CanonicalReport r) {
        return !r.getPeriodFromUtc().isEmpty()
                || !r.getPeriodToUtc().isEmpty()
                || !r.getGeneratedAtUtc().isEmpty();
    }

    private static String producerJson(CanonicalReport r) {
        StringBuilder sb = new StringBuilder(128);
        sb.append("{");
        boolean first = true;
        if (!r.getProducerId().isEmpty()) {
            first = appendKv(sb, first, "producer_id", quote(r.getProducerId()));
        }
        if (!r.getProducerDisplayName().isEmpty()) {
            first = appendKv(sb, first, "producer_display_name", quote(r.getProducerDisplayName()));
        }
        if (r.getProducerShardId() != 0) {
            first =
                    appendKv(
                            sb,
                            first,
                            "producer_shard_id",
                            Integer.toString(r.getProducerShardId()));
        }
        if (!r.getSourceName().isEmpty()) {
            first = appendKv(sb, first, "source_name", quote(r.getSourceName()));
        }
        sb.append("}");
        return sb.toString();
    }

    private static String periodUtcJson(CanonicalReport r) {
        StringBuilder sb = new StringBuilder(128);
        sb.append("{");
        boolean first = true;
        if (!r.getPeriodFromUtc().isEmpty()) {
            first = appendKv(sb, first, "period_from_utc", quote(r.getPeriodFromUtc()));
        }
        if (!r.getPeriodToUtc().isEmpty()) {
            first = appendKv(sb, first, "period_to_utc", quote(r.getPeriodToUtc()));
        }
        if (!r.getGeneratedAtUtc().isEmpty()) {
            first = appendKv(sb, first, "generated_at_utc", quote(r.getGeneratedAtUtc()));
        }
        sb.append("}");
        return sb.toString();
    }

    private static String eventManifestJson(CanonicalReport r) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("[");
        boolean firstEntry = true;
        for (EventManifestEntry e : r.getEventManifestList()) {
            if (!firstEntry) sb.append(",");
            firstEntry = false;
            sb.append("{");
            sb.append("\"chain_seq\":").append(e.getChainSeq());
            sb.append(",\"event_type\":").append(quote(e.getEventType()));
            sb.append(",\"event_hash\":").append(quote(hex(e.getEventHash())));
            sb.append(",\"hlc_utc\":").append(quote(e.getHlcUtc()));
            sb.append(",\"signers\":").append(e.getSignerFingerprintsCount());
            sb.append("}");
        }
        sb.append("]");
        return sb.toString();
    }

    private static String oversightReferencesJson(CanonicalReport r) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("[");
        boolean firstEntry = true;
        for (HumanOversightReference o : r.getOversightReferencesList()) {
            if (!firstEntry) sb.append(",");
            firstEntry = false;
            sb.append("{");
            sb.append("\"reviewer_fingerprint\":").append(quote(o.getReviewerFingerprint()));
            sb.append(",\"action\":").append(quote(o.getAction()));
            sb.append(",\"referenced_event_hash\":").append(quote(hex(o.getReferencedEventHash())));
            sb.append(",\"rationale\":").append(quote(o.getRationale()));
            sb.append("}");
        }
        sb.append("]");
        return sb.toString();
    }

    private static boolean appendKv(StringBuilder sb, boolean first, String key, String rawValue) {
        if (!first) sb.append(",");
        sb.append("\"").append(key).append("\":").append(rawValue);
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
