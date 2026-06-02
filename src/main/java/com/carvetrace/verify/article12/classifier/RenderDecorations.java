/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.classifier;

/**
 * Render-time decorations shared by the AI Evidence Coverage + AI Decision Audit renderer families
 * (HTML / Markdown × 2 report shapes = 4 callers). Each helper resolves a presentation issue that
 * stems from a {@link com.carvetrace.protocol.report.proto.OperationalSummary} field carrying a raw
 * hex schema_hash, a hex model_version_hash fallback, or the {@code "undecoded_schema_hash=..."}
 * sentinel — see chantier Y' (2026-05-26) for full rationale.
 *
 * <p>Render-time only — the signed proto is strictly unchanged.
 */
public final class RenderDecorations {

    /** Sentinel emitted by {@code RawPayloadFallbackDecoder} when no decoder is registered. */
    private static final String UNDECODED_SENTINEL_PREFIX = "undecoded_schema_hash=";

    private RenderDecorations() {}

    /**
     * Resolve a hex schema_hash key to its canonical event-type label via {@link
     * EventTypeClassifier#DEFAULT}. Unknown hashes pass through unchanged.
     */
    public static String eventTypeLabel(String hexKey) {
        return EventTypeClassifier.DEFAULT.resolveHexLabel(hexKey);
    }

    /**
     * {@code true} if the supplied outcome string is the {@code undecoded_schema_hash=...} sentinel
     * emitted for events without a registered outcome-extractor (dataset / bias / retention /
     * session). These aren't decisions and should be filtered from any visible "decision outcome"
     * surface.
     */
    public static boolean isUndecodedSentinel(String outcome) {
        return outcome != null && outcome.startsWith(UNDECODED_SENTINEL_PREFIX);
    }

    /**
     * Replace an undecoded-sentinel decision option with an em-dash placeholder. Used when the
     * sample row must remain visible (Representative Decisions table) but the unreadable sentinel
     * shouldn't be in the auditor's prose.
     */
    public static String decisionOptionOrDash(String selectedOption) {
        return isUndecodedSentinel(selectedOption) || selectedOption == null ? "—" : selectedOption;
    }

    /**
     * Replace a 64-char hex model_version (the fallback {@code AiInferenceEventDecoder} writes when
     * no semver is supplied) with an em-dash. Real semvers pass through.
     */
    public static String modelVersionOrDash(String version) {
        return isHexHash(version) ? "—" : (version == null ? "" : version);
    }

    /**
     * Assemble an Actor display string ({@code "id v1.2.3 (type)"}) while skipping pieces that are
     * empty or are the hex-hash fallback. Examples :
     *
     * <ul>
     *   <li>id="facebook/bart-large-mnli", version="cf...64hex...", type="ai_system" → {@code
     *       "facebook/bart-large-mnli (ai_system)"}
     *   <li>id="", version="", type="human" → {@code "— (human)"}
     *   <li>id="acme/scorer", version="2.0.0", type="ai_system" → {@code "acme/scorer v2.0.0
     *       (ai_system)"}
     * </ul>
     */
    public static String actorDisplay(String id, String version, String type) {
        StringBuilder sb = new StringBuilder();
        sb.append(id == null || id.isEmpty() ? "—" : id);
        if (version != null && !version.isEmpty() && !isHexHash(version)) {
            sb.append(" v").append(version);
        }
        if (type != null && !type.isEmpty()) {
            sb.append(" (").append(type).append(")");
        }
        return sb.toString();
    }

    /** Detect 64-char hex hash (used by Actor.version + ModelDistribution.modelVersion). */
    public static boolean isHexHash(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            boolean isHex =
                    (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!isHex) return false;
        }
        return true;
    }
}
