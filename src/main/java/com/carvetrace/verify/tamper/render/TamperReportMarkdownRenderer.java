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
 * Markdown renderer for a {@link RenderedTamperReport}. Same sections as HTML but in markdown
 * tables, with the attestation envelope fenced between explicit delimiters so the verifier can
 * locate it without parsing arbitrary Markdown :
 *
 * <pre>
 *   [CARVETRACE-TAMPER-ATTESTATION-BEGIN
 *   ...base64...
 *   CARVETRACE-TAMPER-ATTESTATION-END]
 * </pre>
 *
 * <p>Reproducibility : same {@link RenderedTamperReport} → byte-identical bytes.
 */
public final class TamperReportMarkdownRenderer {

    public static final String ATTESTATION_BEGIN = "[CARVETRACE-TAMPER-ATTESTATION-BEGIN";
    public static final String ATTESTATION_END = "CARVETRACE-TAMPER-ATTESTATION-END]";

    private TamperReportMarkdownRenderer() {}

    public static byte[] render(RenderedTamperReport rendered) {
        return renderText(rendered).getBytes(StandardCharsets.UTF_8);
    }

    public static String renderText(RenderedTamperReport rendered) {
        TamperReport r = rendered.report();
        StringBuilder sb = new StringBuilder(4096);
        sb.append("# CarveTrace Tamper Report\n\n");
        sb.append("**Verdict:** `TAMPERING_DETECTED`\n\n");
        sb.append("**Type:** ")
                .append(TamperReportHtmlRenderer.humaniseTamperType(r.getType()))
                .append("\n\n");

        sb.append("## Producer\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Producer ID | `").append(r.getProducerId()).append("` |\n");
        sb.append("| Display name | ").append(r.getProducerDisplayName()).append(" |\n");
        sb.append("| Shard ID | ").append(r.getProducerShardId()).append(" |\n");
        sb.append("| Key fingerprint | `")
                .append(hex(r.getProducerKeyFingerprint()))
                .append("` |\n");
        sb.append("| Carve data source | `").append(r.getCarveDataSource()).append("` |\n\n");

        sb.append("## Divergence\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| First divergence seq | ").append(r.getFirstDivergenceSeq()).append(" |\n");
        sb.append("| Event hash | `")
                .append(shortHex(r.getFirstDivergenceEventHash()))
                .append("` |\n");
        sb.append("| Expected parent_hash | `")
                .append(shortHex(r.getExpectedParentHash()))
                .append("` |\n");
        sb.append("| Actual parent_hash | `")
                .append(shortHex(r.getActualParentHash()))
                .append("` |\n");
        sb.append("| Reason | ").append(r.getDivergenceReason()).append(" |\n");
        sb.append("| Axis | `").append(r.getAxisAttribution()).append("` |\n\n");

        sb.append("## Temporal bounds\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Detection window (UTC) | ").append(r.getDetectionWindowUtc()).append(" |\n");
        if (r.hasPreDivergenceAnchor()) {
            TsaAnchor pre = r.getPreDivergenceAnchor();
            sb.append("| Pre-divergence anchor (HLC) | ")
                    .append(pre.getAnchorTimeHlc())
                    .append(" (")
                    .append(pre.getTsaProvider())
                    .append(") |\n");
        }
        if (r.hasPostDivergenceAnchor()) {
            TsaAnchor post = r.getPostDivergenceAnchor();
            sb.append("| Post-divergence anchor (HLC) | ")
                    .append(post.getAnchorTimeHlc())
                    .append(" (")
                    .append(post.getTsaProvider())
                    .append(") |\n");
        }
        sb.append("\n");

        sb.append("## Scope\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Events checked | ").append(r.getEventsChecked()).append(" |\n");
        sb.append("| Check duration (ms) | ").append(r.getCheckDurationMs()).append(" |\n");
        sb.append("| Generated at HLC | ").append(r.getGeneratedAtHlc()).append(" |\n");
        if (!r.getGeneratedAtUtc().isEmpty()) {
            sb.append("| Generated at UTC | ").append(r.getGeneratedAtUtc()).append(" |\n");
        }
        sb.append("| Schema version | `").append(r.getSchemaVersion()).append("` |\n\n");

        String b64 = Base64.getEncoder().withoutPadding().encodeToString(r.toByteArray());
        sb.append("## Cryptographic Attestation\n\n");
        sb.append("```\n").append(ATTESTATION_BEGIN).append("\n");
        sb.append(b64).append("\n");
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
}
