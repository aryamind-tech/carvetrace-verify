/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import java.util.Map;

/**
 * CARVETRACE.LAW_INDEPENDENCE Phase 0 (2026-06-04) — single source of truth for the
 * article-reference (wire value) → capability label (rendered string) mapping, used by every report
 * renderer (HTML / Markdown / PDF / JSON / XML).
 *
 * <p>Engine emits article references as wire strings ("12.1", "12.2a", "14", …). Renderers NEVER
 * print those raw — every section title, table row, verdict header looks up the capability label
 * via {@link #capabilityLabelFor}. Internal proto types, field accessors, DTOs, and class names
 * that contain "Article" stay untouched (chain-stable schemas + REST contract).
 *
 * <p>D2 ruling : "12.2d" and "14" map to DISTINCT capability labels named by what differs. "12.2d"
 * is presence-of-oversight-with-binding (post-U1 chain-resolved binding gate) ; "14" is the
 * in-depth Article14Audit verdict (binding + rationale + override observation).
 */
public final class CapabilityLabels {

    private CapabilityLabels() {}

    private static final Map<String, String> BY_ARTICLE =
            Map.of(
                    "12.1", "Chain emission",
                    "12.2a", "Operator-session integrity",
                    "12.2b", "Reference-data provenance",
                    "12.2c", "AI decision recorded",
                    "12.2d", "Human-oversight recorded",
                    "12.3", "Retention attestation",
                    "12.4", "Biometric-match provenance",
                    "14", "Human-oversight verified");

    /**
     * Look up the capability label for an article reference. Unknown references render as the raw
     * wire value (faithful — never invent a label).
     */
    public static String capabilityLabelFor(String articleReference) {
        if (articleReference == null) return "";
        return BY_ARTICLE.getOrDefault(articleReference, articleReference);
    }
}
