/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

/** Operator patch P2.A — shim contract tests for 4 renderer + 1 parser aliases. */
@SuppressWarnings({"deprecation", "removal"})
class RendererDeprecatedAliasesTest {

    @Test
    void html_renderer_constants_delegate() {
        assertEquals(
                AiDecisionAuditHtmlRenderer.MIME_TYPE, AnnexIvSupplementHtmlRenderer.MIME_TYPE);
        assertEquals(
                AiDecisionAuditHtmlRenderer.PDF_ATTACHMENT_NAME,
                AnnexIvSupplementHtmlRenderer.PDF_ATTACHMENT_NAME);
    }

    @Test
    void json_renderer_constants_delegate() {
        assertEquals(
                AiDecisionAuditJsonRenderer.ATTESTATION_KEY,
                AnnexIvSupplementJsonRenderer.ATTESTATION_KEY);
    }

    @Test
    void markdown_renderer_constants_delegate() {
        assertEquals(
                AiDecisionAuditMarkdownRenderer.ATTESTATION_BEGIN,
                AnnexIvSupplementMarkdownRenderer.ATTESTATION_BEGIN);
        assertEquals(
                AiDecisionAuditMarkdownRenderer.ATTESTATION_END,
                AnnexIvSupplementMarkdownRenderer.ATTESTATION_END);
    }

    @Test
    void pdf_renderer_shim_exists() {
        // PDF renderer has no constants ; pin that the static render method is present.
        java.lang.reflect.Method m =
                Arrays.stream(AnnexIvSupplementPdfRenderer.class.getMethods())
                        .filter(x -> x.getName().equals("render"))
                        .findFirst()
                        .orElseThrow();
        assertEquals(1, m.getParameterCount());
        assertNotNull(m);
    }

    @Test
    void rendered_annex_iv_supplement_parser_shim_exists() {
        // Parser is a static-utility shim ; pin both methods.
        java.lang.reflect.Method[] methods = RenderedAnnexIvSupplementParser.class.getMethods();
        assertEquals(
                1,
                Arrays.stream(methods).filter(m -> m.getName().equals("detectFormat")).count(),
                "detectFormat present");
        assertEquals(
                1,
                Arrays.stream(methods).filter(m -> m.getName().equals("parse")).count(),
                "parse present");
    }
}
