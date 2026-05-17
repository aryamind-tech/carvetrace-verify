/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper.render;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.carvetrace.protocol.tamper.proto.TamperType;
import com.carvetrace.verify.tamper.TamperReportSigner;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Pins the contract for the 4 tamper-report renderers : (a) reproducibility for PDF, (b) each
 * format roundtrips through {@link RenderedTamperReportParser} and recovers the original signed
 * {@link TamperReport}.
 */
class TamperReportRenderersTest {

    private static KeyPair kp;
    private static byte[] fingerprint;
    private static RenderedTamperReport sample;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = MessageDigest.getInstance("SHA-256").digest(kp.getPublic().getEncoded());

        TsaAnchor preAnchor =
                TsaAnchor.newBuilder()
                        .setAnchorTimeHlc(1715731200000L)
                        .setTsaProvider("DigiCert")
                        .setChainHeadAtAnchor(ByteString.copyFrom(new byte[32]))
                        .build();
        TsaAnchor postAnchor =
                TsaAnchor.newBuilder()
                        .setAnchorTimeHlc(1715817600000L)
                        .setTsaProvider("Sectigo")
                        .setChainHeadAtAnchor(ByteString.copyFrom(new byte[32]))
                        .build();

        TamperReport unsigned =
                TamperReport.newBuilder()
                        .setSchemaVersion("carvetrace.tamper-report.v1")
                        .setGeneratedAtHlc(1715817600000L)
                        .setGeneratedAtUtc("2024-05-16T00:00:00Z")
                        .setProducerId("acme")
                        .setProducerDisplayName("ACME Corp")
                        .setProducerShardId(3)
                        .setProducerKeyFingerprint(ByteString.copyFrom(fingerprint))
                        .setCarveDataSource("/var/lib/carvetrace/payments")
                        .setType(TamperType.TAMPER_CHAIN_LINK_BROKEN)
                        .setFirstDivergenceSeq(42)
                        .setFirstDivergenceEventHash(ByteString.copyFrom(new byte[32]))
                        .setExpectedParentHash(ByteString.copyFrom(new byte[32]))
                        .setActualParentHash(ByteString.copyFrom(new byte[32]))
                        .setDivergenceReason("event 42 parent_hash mismatch")
                        .setAxisAttribution("chain_integrity")
                        .setPreDivergenceAnchor(preAnchor)
                        .setPostDivergenceAnchor(postAnchor)
                        .setDetectionWindowUtc(
                                "between 2024-05-15T00:00:00Z and 2024-05-16T00:00:00Z")
                        .setEventsChecked(1000L)
                        .setCheckDurationMs(125L)
                        .build();
        Attestation att = TamperReportSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        TamperReport signed = unsigned.toBuilder().setAttestation(att).build();
        sample = new RenderedTamperReport(signed);
    }

    // ---- PDF reproducibility ----

    @Test
    void pdf_render_is_byte_reproducible() {
        byte[] a = TamperReportPdfRenderer.render(sample);
        byte[] b = TamperReportPdfRenderer.render(sample);
        assertArrayEquals(a, b, "Tamper PDF MUST be byte-identical for identical inputs");
        assertEquals('%', (char) a[0]);
        assertEquals('P', (char) a[1]);
    }

    // ---- Section presence ----

    @Test
    void html_render_contains_expected_sections() {
        byte[] html = TamperReportHtmlRenderer.render(sample);
        String s = new String(html, StandardCharsets.UTF_8);
        assertTrue(s.contains("TAMPERING_DETECTED"), "verdict banner missing");
        assertTrue(s.contains("Chain link broken"), "humanised tamper type missing");
        assertTrue(s.contains("<h2>Producer</h2>"), "producer section missing");
        assertTrue(s.contains("<h2>Divergence</h2>"), "divergence section missing");
        assertTrue(s.contains("<h2>Temporal bounds</h2>"), "temporal bounds section missing");
        assertTrue(s.contains("<h2>Scope</h2>"), "scope section missing");
        assertTrue(
                s.contains(TamperReportHtmlRenderer.MIME_TYPE),
                "embedded attestation MIME type missing");
        assertTrue(s.contains("DigiCert"), "pre-divergence anchor missing");
        assertTrue(s.contains("Sectigo"), "post-divergence anchor missing");
    }

    @Test
    void markdown_render_contains_expected_sections() {
        byte[] md = TamperReportMarkdownRenderer.render(sample);
        String s = new String(md, StandardCharsets.UTF_8);
        assertTrue(s.contains("# CarveTrace Tamper Report"), "header missing");
        assertTrue(s.contains("**Verdict:** `TAMPERING_DETECTED`"), "verdict missing");
        assertTrue(s.contains("Chain link broken"), "humanised tamper type missing");
        assertTrue(s.contains("## Producer"), "producer section missing");
        assertTrue(s.contains("## Divergence"), "divergence section missing");
        assertTrue(s.contains("## Temporal bounds"), "temporal section missing");
        assertTrue(s.contains("## Scope"), "scope section missing");
        assertTrue(
                s.contains(TamperReportMarkdownRenderer.ATTESTATION_BEGIN),
                "attestation begin delimiter missing");
        assertTrue(
                s.contains(TamperReportMarkdownRenderer.ATTESTATION_END),
                "attestation end delimiter missing");
    }

    // ---- Roundtrip via parser ----

    @Test
    void json_render_roundtrips_via_parser() {
        byte[] json = TamperReportJsonRenderer.render(sample);
        assertEquals(
                RenderedTamperReportParser.Format.JSON,
                RenderedTamperReportParser.detectFormat(json));
        RenderedTamperReport recovered = RenderedTamperReportParser.parse(json);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void html_render_roundtrips_via_parser() {
        byte[] html = TamperReportHtmlRenderer.render(sample);
        assertEquals(
                RenderedTamperReportParser.Format.HTML,
                RenderedTamperReportParser.detectFormat(html));
        RenderedTamperReport recovered = RenderedTamperReportParser.parse(html);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void pdf_render_roundtrips_via_parser() {
        byte[] pdf = TamperReportPdfRenderer.render(sample);
        assertEquals(
                RenderedTamperReportParser.Format.PDF,
                RenderedTamperReportParser.detectFormat(pdf));
        RenderedTamperReport recovered = RenderedTamperReportParser.parse(pdf);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void markdown_render_roundtrips_via_parser() {
        byte[] md = TamperReportMarkdownRenderer.render(sample);
        assertEquals(
                RenderedTamperReportParser.Format.MARKDOWN,
                RenderedTamperReportParser.detectFormat(md));
        RenderedTamperReport recovered = RenderedTamperReportParser.parse(md);
        assertEquals(sample.report(), recovered.report());
    }
}
