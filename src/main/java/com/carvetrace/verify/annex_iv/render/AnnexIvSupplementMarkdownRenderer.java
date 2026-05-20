/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

/**
 * v0.3 alias for {@link AiDecisionAuditMarkdownRenderer}. Static-method + static-constant delegate.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditMarkdownRenderer} instead. Will be removed in
 *     v0.5 ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class AnnexIvSupplementMarkdownRenderer {

    private AnnexIvSupplementMarkdownRenderer() {}

    /**
     * @see AiDecisionAuditMarkdownRenderer#ATTESTATION_BEGIN
     */
    public static final String ATTESTATION_BEGIN =
            AiDecisionAuditMarkdownRenderer.ATTESTATION_BEGIN;

    /**
     * @see AiDecisionAuditMarkdownRenderer#ATTESTATION_END
     */
    public static final String ATTESTATION_END = AiDecisionAuditMarkdownRenderer.ATTESTATION_END;

    /**
     * @see AiDecisionAuditMarkdownRenderer#renderText
     */
    public static String renderText(RenderedAiDecisionAuditReport rendered) {
        return AiDecisionAuditMarkdownRenderer.renderText(rendered);
    }
}
