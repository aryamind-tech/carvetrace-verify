/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.verify.report.AttestationSigner;
import com.carvetrace.verify.report.CanonicalReportBuilder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.LAW_INDEPENDENCE Phase D — pins the three-layer report structure on the reconciliation
 * renderers. Exec → Compliance → Technical, in that order, with a plain-language verdict narrative
 * in Layer 1 and UTC-derived datetimes alongside HLC in Layer 3.
 */
class ThreeLayerStructureTest {

    private static RenderedReport sample;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] fingerprint = AttestationSigner.fingerprintOf(kp.getPublic());
        CanonicalReport report =
                new CanonicalReportBuilder()
                        .generatedAtHlc(1717593600000L)
                        .verdict(CanonicalReport.Verdict.VERIFIED)
                        .carveDataSource("/var/lib/carvetrace/ai-decisions")
                        .externalSource("")
                        .sourceType("chain-internal verification (no external source)")
                        .period(1717507200000L, 1717593600000L)
                        .counts(0L, 0L, 0L)
                        .chainRoot(new byte[32])
                        .producerKeyFingerprint(fingerprint)
                        .build();
        Attestation att =
                AttestationSigner.sign(report, kp.getPrivate(), fingerprint, 1717593600000L);
        sample = new RenderedReport(report, att);
    }

    @Test
    void markdown_emits_three_layer_eyebrows_in_order() {
        String md = new String(MarkdownReportRenderer.render(sample), StandardCharsets.UTF_8);
        int layer1 = md.indexOf("LAYER 1 · EXECUTIVE");
        int layer2 = md.indexOf("LAYER 2 · WHAT WAS VERIFIED");
        int layer3 = md.indexOf("LAYER 3 · CRYPTOGRAPHIC EVIDENCE");
        assertTrue(layer1 > 0, "Markdown MUST carry Layer 1 eyebrow — got :\n" + md);
        assertTrue(layer2 > layer1, "Layer 2 eyebrow MUST follow Layer 1");
        assertTrue(layer3 > layer2, "Layer 3 eyebrow MUST follow Layer 2");
    }

    @Test
    void html_emits_three_layer_eyebrows_in_order() {
        String html = new String(HtmlReportRenderer.render(sample), StandardCharsets.UTF_8);
        int layer1 = html.indexOf("Layer 1 · Executive");
        int layer2 = html.indexOf("Layer 2 · What was verified");
        int layer3 = html.indexOf("Layer 3 · Cryptographic evidence");
        assertTrue(layer1 > 0, "HTML MUST carry Layer 1 eyebrow");
        assertTrue(layer2 > layer1, "Layer 2 eyebrow MUST follow Layer 1");
        assertTrue(layer3 > layer2, "Layer 3 eyebrow MUST follow Layer 2");
    }

    @Test
    void verdict_carries_plain_language_narrative_not_just_enum() {
        // Phase D3 — narrative now cites counts ("all 7 declared capabilities …"). The enum
        // label "VERIFIED" still leads ; the prose body cites the count behind the verdict.
        String md = new String(MarkdownReportRenderer.render(sample), StandardCharsets.UTF_8);
        assertTrue(
                md.contains("VERIFIED"), "verdict label still visible (regulator can grep for it)");
        assertTrue(
                md.contains("declared capabilities earned chain-resolved evidence"),
                "verdict line MUST carry a plain-language explanation for the regulator ;"
                        + " got :\n"
                        + md);
    }

    @Test
    void layer_3_carries_hlc_alongside_derived_utc() {
        String md = new String(MarkdownReportRenderer.render(sample), StandardCharsets.UTF_8);
        // generatedAtHlc 1717593600000 ms → ISO_INSTANT yields 2024-06-05T13:20:00Z
        assertTrue(
                md.contains("1717593600000"),
                "Layer 3 MUST preserve the raw HLC alongside UTC for the cryptographic verifier");
        assertTrue(
                md.contains("2024-06-05T13:20:00Z"),
                "Layer 3 MUST derive UTC from HLC at render time for the human reader — got :\n"
                        + md);
    }
}
