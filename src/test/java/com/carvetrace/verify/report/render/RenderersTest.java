/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.verify.report.AttestationSigner;
import com.carvetrace.verify.report.AttestationVerifier;
import com.carvetrace.verify.report.CanonicalReportBuilder;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Phase 2.3 — pins the contract for the 4 renderers : (a) reproducibility (same input → byte-
 * identical output), (b) embedded attestation roundtrips through the format-specific surface and
 * still verifies under the producer's public key.
 */
class RenderersTest {

    private static KeyPair kp;
    private static byte[] fingerprint;
    private static RenderedReport sample;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = AttestationSigner.fingerprintOf(kp.getPublic());

        CanonicalReport report =
                new CanonicalReportBuilder()
                        .generatedAtHlc(1715817600000L)
                        .verdict(CanonicalReport.Verdict.VERIFIED)
                        .carveDataSource("/var/lib/carvetrace/payments")
                        .externalSource("jdbc:postgresql://db/payments")
                        .sourceType("jdbc")
                        .period(1715731200000L, 1715817600000L)
                        .counts(1000L, 1000L, 1000L)
                        .article12Mapping(
                                Article12Coverage.newBuilder()
                                        .setArticle121(Article12Coverage.ComplianceStatus.VERIFIED)
                                        .setArticle122A(Article12Coverage.ComplianceStatus.VERIFIED)
                                        .build())
                        .chainRoot(new byte[32])
                        .producerKeyFingerprint(fingerprint)
                        .build();
        Attestation att =
                AttestationSigner.sign(report, kp.getPrivate(), fingerprint, 1715817600000L);
        sample = new RenderedReport(report, att);
    }

    // ---- HTML ----

    @Test
    void html_render_is_byte_reproducible() {
        byte[] a = HtmlReportRenderer.render(sample);
        byte[] b = HtmlReportRenderer.render(sample);
        assertArrayEquals(a, b, "HTML render MUST be byte-identical for identical inputs");
    }

    @Test
    void html_embeds_attestation_recoverable_via_parser_and_verifies() throws Exception {
        byte[] html = HtmlReportRenderer.render(sample);
        RenderedReport recovered = RenderedReportParser.parse(html);
        AttestationVerifier.Result res =
                AttestationVerifier.verify(
                        recovered.report(), recovered.attestation(), kp.getPublic());
        assertTrue(res.ok(), () -> "recovered HTML attestation MUST verify ; got: " + res);
    }

    @Test
    void html_format_detected_by_parser() {
        byte[] html = HtmlReportRenderer.render(sample);
        assertEquals(RenderedReportParser.Format.HTML, RenderedReportParser.detectFormat(html));
    }

    // ---- Markdown ----

    @Test
    void markdown_render_is_byte_reproducible() {
        byte[] a = MarkdownReportRenderer.render(sample);
        byte[] b = MarkdownReportRenderer.render(sample);
        assertArrayEquals(a, b);
    }

    @Test
    void markdown_embeds_attestation_recoverable_via_parser_and_verifies() throws Exception {
        byte[] md = MarkdownReportRenderer.render(sample);
        RenderedReport recovered = RenderedReportParser.parse(md);
        AttestationVerifier.Result res =
                AttestationVerifier.verify(
                        recovered.report(), recovered.attestation(), kp.getPublic());
        assertTrue(res.ok(), () -> "recovered Markdown attestation MUST verify ; got: " + res);
    }

    @Test
    void markdown_format_detected_by_parser() {
        byte[] md = MarkdownReportRenderer.render(sample);
        assertEquals(RenderedReportParser.Format.MARKDOWN, RenderedReportParser.detectFormat(md));
    }

    // ---- JSON ----

    @Test
    void json_render_is_byte_reproducible() {
        byte[] a = JsonReportRenderer.render(sample);
        byte[] b = JsonReportRenderer.render(sample);
        assertArrayEquals(a, b);
    }

    @Test
    void json_embeds_attestation_recoverable_via_parser_and_verifies() throws Exception {
        byte[] json = JsonReportRenderer.render(sample);
        RenderedReport recovered = RenderedReportParser.parse(json);
        AttestationVerifier.Result res =
                AttestationVerifier.verify(
                        recovered.report(), recovered.attestation(), kp.getPublic());
        assertTrue(res.ok(), () -> "recovered JSON attestation MUST verify ; got: " + res);
    }

    @Test
    void json_format_detected_by_parser() {
        byte[] json = JsonReportRenderer.render(sample);
        assertEquals(RenderedReportParser.Format.JSON, RenderedReportParser.detectFormat(json));
    }

    // ---- PDF ----

    @Test
    void pdf_render_starts_with_pdf_magic() {
        byte[] pdf = PdfReportRenderer.render(sample);
        assertTrue(pdf.length > 1024, "PDF MUST be > 1 KB ; got " + pdf.length);
        assertEquals('%', (char) pdf[0]);
        assertEquals('P', (char) pdf[1]);
        assertEquals('D', (char) pdf[2]);
        assertEquals('F', (char) pdf[3]);
    }

    @Test
    void pdf_render_is_byte_reproducible() {
        // Issue 9.5 fix : PDF /CreationDate, /ModDate, /Producer, /Creator, and /ID are all
        // pinned to canonical-report values, so two renders MUST produce identical bytes.
        byte[] a = PdfReportRenderer.render(sample);
        byte[] b = PdfReportRenderer.render(sample);
        assertArrayEquals(
                a,
                b,
                "PDF MUST be byte-identical for identical inputs (Issue 9.5 reproducibility fix)");
    }

    @Test
    void pdf_embeds_attestation_recoverable_via_parser_and_verifies() throws Exception {
        byte[] pdf = PdfReportRenderer.render(sample);
        RenderedReport recovered = RenderedReportParser.parse(pdf);
        AttestationVerifier.Result res =
                AttestationVerifier.verify(
                        recovered.report(), recovered.attestation(), kp.getPublic());
        assertTrue(res.ok(), () -> "recovered PDF attestation MUST verify ; got: " + res);
    }

    @Test
    void pdf_format_detected_by_parser() {
        byte[] pdf = PdfReportRenderer.render(sample);
        assertEquals(RenderedReportParser.Format.PDF, RenderedReportParser.detectFormat(pdf));
    }

    // ---- Cross-format invariant ----

    @Test
    void all_formats_recover_the_same_canonical_hash() throws Exception {
        byte[] html = HtmlReportRenderer.render(sample);
        byte[] md = MarkdownReportRenderer.render(sample);
        byte[] json = JsonReportRenderer.render(sample);
        byte[] pdf = PdfReportRenderer.render(sample);

        byte[] hashHtml =
                RenderedReportParser.parse(html).attestation().getCanonicalHash().toByteArray();
        byte[] hashMd =
                RenderedReportParser.parse(md).attestation().getCanonicalHash().toByteArray();
        byte[] hashJson =
                RenderedReportParser.parse(json).attestation().getCanonicalHash().toByteArray();
        byte[] hashPdf =
                RenderedReportParser.parse(pdf).attestation().getCanonicalHash().toByteArray();

        assertArrayEquals(hashHtml, hashMd);
        assertArrayEquals(hashHtml, hashJson);
        assertArrayEquals(hashHtml, hashPdf);
    }

    @Test
    void parser_rejects_unknown_format() {
        byte[] junk = new byte[] {0x00, 0x01, 0x02, 0x03, 0x04};
        assertEquals(RenderedReportParser.Format.UNKNOWN, RenderedReportParser.detectFormat(junk));
    }
}
