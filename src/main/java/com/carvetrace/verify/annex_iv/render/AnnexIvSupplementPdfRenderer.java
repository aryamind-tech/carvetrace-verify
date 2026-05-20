/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

/**
 * v0.3 alias for {@link AiDecisionAuditPdfRenderer}. Static-method delegate.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditPdfRenderer} instead. Will be removed in v0.5
 *     ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class AnnexIvSupplementPdfRenderer {

    private AnnexIvSupplementPdfRenderer() {}

    /**
     * @see AiDecisionAuditPdfRenderer#render
     */
    public static byte[] render(RenderedAiDecisionAuditReport rendered) {
        return AiDecisionAuditPdfRenderer.render(rendered);
    }
}
