/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import static org.junit.jupiter.api.Assertions.assertFalse;

import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.verify.report.AttestationSigner;
import com.carvetrace.verify.report.CanonicalReportBuilder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.LAW_INDEPENDENCE Phase L — pins the zero-law-token rule on user-facing rendered
 * output. The reconciliation report's HTML + Markdown surfaces MUST NOT emit any statute names ("EU
 * AI Act", "Annex IV", "eIDAS", "Article 12", "Article 14"). Capability vocabulary only.
 *
 * <p>This test is a regression dam : if any renderer (or a downstream change to Article12Coverage
 * labelling) reintroduces a forbidden token, this test fails loudly. The proof of independence is
 * "the prospect's regulator opens the report and sees what was proved, not which paragraph of which
 * statute the vendor thinks it maps to".
 */
class LawTokenRegressionTest {

    private static final List<String> FORBIDDEN_TOKENS =
            List.of(
                    "EU AI Act",
                    "Annex IV",
                    "eIDAS-qualified",
                    "Article 12.",
                    "Article 14",
                    "article-12,",
                    "14.4(a)",
                    "14.4(c)",
                    "14.4(d)");

    private static RenderedReport sample;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] fingerprint = AttestationSigner.fingerprintOf(kp.getPublic());

        CanonicalReport report =
                new CanonicalReportBuilder()
                        .generatedAtHlc(1715817600000L)
                        .verdict(CanonicalReport.Verdict.VERIFIED)
                        .carveDataSource("/var/lib/carvetrace/payments")
                        .externalSource("")
                        .sourceType("chain-internal verification (no external source)")
                        .period(1715731200000L, 1715817600000L)
                        .counts(0L, 0L, 0L)
                        .article12Mapping(
                                Article12Coverage.newBuilder()
                                        .setArticle121(Article12Coverage.ComplianceStatus.VERIFIED)
                                        .setArticle122A(Article12Coverage.ComplianceStatus.VERIFIED)
                                        .setArticle122D(Article12Coverage.ComplianceStatus.FAILED)
                                        .build())
                        .chainRoot(new byte[32])
                        .producerKeyFingerprint(fingerprint)
                        .build();
        Attestation att =
                AttestationSigner.sign(report, kp.getPrivate(), fingerprint, 1715817600000L);
        sample = new RenderedReport(report, att);
    }

    @Test
    void markdown_renderer_emits_zero_law_tokens() {
        String md = new String(MarkdownReportRenderer.render(sample), StandardCharsets.UTF_8);
        for (String token : FORBIDDEN_TOKENS) {
            assertFalse(
                    md.contains(token),
                    () ->
                            "Markdown renderer leaks forbidden law token '"
                                    + token
                                    + "' — Phase L violation. Render :\n"
                                    + md);
        }
    }

    @Test
    void html_renderer_emits_zero_law_tokens() {
        String html = new String(HtmlReportRenderer.render(sample), StandardCharsets.UTF_8);
        for (String token : FORBIDDEN_TOKENS) {
            assertFalse(
                    html.contains(token),
                    () ->
                            "HTML renderer leaks forbidden law token '"
                                    + token
                                    + "' — Phase L violation");
        }
    }
}
