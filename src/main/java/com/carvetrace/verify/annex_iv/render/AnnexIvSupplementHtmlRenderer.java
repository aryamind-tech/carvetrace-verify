/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;

/**
 * v0.3 alias for {@link AiDecisionAuditHtmlRenderer}. Static-method + static-constant delegate.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditHtmlRenderer} instead. Will be removed in v0.5
 *     ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class AnnexIvSupplementHtmlRenderer {

    private AnnexIvSupplementHtmlRenderer() {}

    /**
     * @see AiDecisionAuditHtmlRenderer#MIME_TYPE
     */
    public static final String MIME_TYPE = AiDecisionAuditHtmlRenderer.MIME_TYPE;

    /**
     * @see AiDecisionAuditHtmlRenderer#PDF_ATTACHMENT_NAME
     */
    public static final String PDF_ATTACHMENT_NAME =
            AiDecisionAuditHtmlRenderer.PDF_ATTACHMENT_NAME;

    /**
     * @see AiDecisionAuditHtmlRenderer#render
     */
    public static byte[] render(RenderedAiDecisionAuditReport rendered) {
        return AiDecisionAuditHtmlRenderer.render(rendered);
    }

    /**
     * @see AiDecisionAuditHtmlRenderer#renderXhtml
     */
    public static String renderXhtml(RenderedAiDecisionAuditReport rendered) {
        return AiDecisionAuditHtmlRenderer.renderXhtml(rendered);
    }

    /**
     * @see AiDecisionAuditHtmlRenderer#renderBody
     */
    public static String renderBody(AnnexIvAuditTrailSupplement s) {
        return AiDecisionAuditHtmlRenderer.renderBody(s);
    }
}
