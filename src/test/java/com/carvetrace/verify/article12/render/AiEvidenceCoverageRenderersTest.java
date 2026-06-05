/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Actor;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.Decision;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.protocol.report.proto.OperationalSummary;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.Subject;
import com.carvetrace.protocol.report.proto.TsaCoverage;
import com.carvetrace.verify.article12.AiEvidenceCoverageBuilder;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSigner;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 4b — pins the contract for the 4 coverage-shape renderers : (a)
 * PDF reproducibility, (b) HTML + Markdown carry the expected section headings, (c) each format
 * round-trips through {@link RenderedAiEvidenceCoverageReportParser}, (d) the parser rejects
 * garbage input, (e) Phase 4a rich behaviours (privacy badge, risk callout above Operational
 * Summary, Independent Verification block) all surface for the coverage shape too.
 */
class AiEvidenceCoverageRenderersTest {

    private static KeyPair kp;
    private static byte[] fingerprint;
    private static RenderedAiEvidenceCoverageReport sample;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = MessageDigest.getInstance("SHA-256").digest(kp.getPublic().getEncoded());
        sample = new RenderedAiEvidenceCoverageReport(signedRichReport());
    }

    @Test
    void pdf_render_is_byte_reproducible() {
        byte[] a = AiEvidenceCoveragePdfRenderer.render(sample);
        byte[] b = AiEvidenceCoveragePdfRenderer.render(sample);
        assertArrayEquals(a, b, "coverage PDF MUST be byte-identical for identical inputs");
        assertEquals('%', (char) a[0]);
        assertEquals('P', (char) a[1]);
    }

    @Test
    void html_render_contains_expected_section_headings() {
        // CARVETRACE.LAW_INDEPENDENCE Phase D3 — Layer 2 reorder. The per-decision dossier
        // ("Decisions reviewed") now LEADS ; the capability grid demotes to "Capability
        // summary". Operational aggregates section is now an h2 in its own right.
        String html = htmlString(sample);
        assertTrue(html.contains("AI Evidence Coverage Report"), "v0.4 title");
        assertTrue(html.contains("Cryptographic Integrity Verification"), "section 2");
        assertTrue(
                html.contains("Operational summary") || html.contains("Operational Summary"),
                "operational summary (h2)");
        assertTrue(html.contains("Capability summary"), "compact capability table");
        assertTrue(html.contains("Independent Verification"), "verifier-recipe section");
        assertTrue(html.contains(AiEvidenceCoverageHtmlRenderer.MIME_TYPE), "embedded MIME");
    }

    @Test
    void markdown_render_contains_expected_section_headings() {
        String md = mdString(sample);
        assertTrue(md.contains("# AI Evidence Coverage Report"), "title");
        assertTrue(md.contains("## Cryptographic Integrity Verification"));
        assertTrue(md.contains("## Operational summary") || md.contains("## Operational Summary"));
        assertTrue(md.contains("## Capability summary"), "compact capability table");
        assertTrue(md.contains("## Independent Verification"));
        assertTrue(md.contains(AiEvidenceCoverageMarkdownRenderer.ATTESTATION_BEGIN));
        assertTrue(md.contains(AiEvidenceCoverageMarkdownRenderer.ATTESTATION_END));
    }

    @Test
    void html_render_roundtrips_via_parser() {
        byte[] html = AiEvidenceCoverageHtmlRenderer.render(sample);
        assertEquals(
                RenderedAiEvidenceCoverageReportParser.Format.HTML,
                RenderedAiEvidenceCoverageReportParser.detectFormat(html));
        RenderedAiEvidenceCoverageReport recovered =
                RenderedAiEvidenceCoverageReportParser.parse(html);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void pdf_render_roundtrips_via_parser() {
        byte[] pdf = AiEvidenceCoveragePdfRenderer.render(sample);
        assertEquals(
                RenderedAiEvidenceCoverageReportParser.Format.PDF,
                RenderedAiEvidenceCoverageReportParser.detectFormat(pdf));
        RenderedAiEvidenceCoverageReport recovered =
                RenderedAiEvidenceCoverageReportParser.parse(pdf);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void markdown_render_roundtrips_via_parser() {
        byte[] md = AiEvidenceCoverageMarkdownRenderer.render(sample);
        assertEquals(
                RenderedAiEvidenceCoverageReportParser.Format.MARKDOWN,
                RenderedAiEvidenceCoverageReportParser.detectFormat(md));
        RenderedAiEvidenceCoverageReport recovered =
                RenderedAiEvidenceCoverageReportParser.parse(md);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void json_render_roundtrips_via_parser() {
        byte[] json = AiEvidenceCoverageJsonRenderer.render(sample);
        assertEquals(
                RenderedAiEvidenceCoverageReportParser.Format.JSON,
                RenderedAiEvidenceCoverageReportParser.detectFormat(json));
        RenderedAiEvidenceCoverageReport recovered =
                RenderedAiEvidenceCoverageReportParser.parse(json);
        assertEquals(sample.report(), recovered.report());
    }

    @Test
    void parser_rejects_random_bytes() {
        byte[] junk = new byte[] {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        assertThrows(
                AiEvidenceCoverageParseException.class,
                () -> RenderedAiEvidenceCoverageReportParser.parse(junk));
    }

    @Test
    void privacy_mode_badge_renders_in_html_and_markdown() {
        String html = htmlString(sample);
        assertTrue(html.contains("<span class=\"privacy-badge"), "badge element");
        assertTrue(html.contains("auditor"), "auditor mode text");
        String md = mdString(sample);
        assertTrue(md.contains("[AUDITOR]"), "md mode in title");
    }

    @Test
    void risk_callout_appears_above_layer_2_dossier() {
        // Phase D3 reorder — the risk callout MUST stay above the per-decision dossier
        // (the new Layer 2 lead). The anti-pattern this guards : risk indicators buried below
        // the body so a regulator reading top-down misses them.
        String html = htmlString(sample);
        int callout = html.indexOf("<div class=\"risk-callout");
        int dossier = html.indexOf("Decisions reviewed");
        assertTrue(callout > 0, "callout div");
        assertTrue(dossier > 0, "decisions-reviewed (dossier) heading");
        assertTrue(
                callout < dossier,
                "risk callout MUST appear ABOVE the per-decision dossier (anti-pattern guard)");
    }

    @Test
    void risk_callout_absent_when_no_indicators() {
        AiEvidenceCoverageReport bare = bareReport().build();
        String html =
                new String(
                        AiEvidenceCoverageHtmlRenderer.render(
                                new RenderedAiEvidenceCoverageReport(bare)),
                        StandardCharsets.UTF_8);
        assertFalse(
                html.contains("<div class=\"risk-callout"),
                "no callout <div> when risk_indicators empty");
    }

    @Test
    void independent_verification_block_renders_shell_command() {
        String html = htmlString(sample);
        assertTrue(html.contains("Independent Verification"));
        assertTrue(html.contains("carvetrace verify"));
        assertTrue(html.contains("ma.aryamind:carvetrace-verify"));
    }

    @Test
    void independent_verification_promises_article_14_atoms_are_checkable_in_wasm() {
        // Phase 3 GATE contract : Article 14 coverage is CHECKABLE, not asserted. The
        // Independent Verification block MUST tell the prospect they can spot-check via
        // the existing WASM verify_oversight_binding entry point.
        String html = htmlString(sample);
        String md = mdString(sample);
        assertTrue(
                html.contains("verify_oversight_binding"),
                "HTML Independent Verification block MUST reference WASM verify_oversight_binding");
        assertTrue(
                html.contains("checkable, not asserted"),
                "HTML MUST surface the Phase 3 GATE honesty contract");
        assertTrue(md.contains("verify_oversight_binding"));
        assertTrue(md.contains("checkable, not asserted"));
    }

    @Test
    void article_14_mapping_renders_evidence_hash_prefix_traceable_to_binding_atom() {
        // PHASE 4 ACCEPTANCE : an audit-produced Article14Mapping renders into a section
        // whose evidence-hash prefix matches the underlying chain hash. The prospect can
        // copy that prefix, find the full hash in raw/events.proto, and feed the bundle
        // to WASM verify_oversight_binding to confirm the binding atom — Java-side
        // aggregation traces to a WASM-verifiable atom.
        byte[] eventHash = new byte[32];
        for (int i = 0; i < 32; i++) eventHash[i] = (byte) (0xAB - i);
        FrameworkMapping fm =
                FrameworkMapping.newBuilder()
                        .setArticle14(
                                FrameworkMapping.Article14Mapping.newBuilder()
                                        .addSubsectionsCovered("oversight-bound")
                                        .addEventsPerSubsection(1)
                                        .addPerSubsectionEvidence(
                                                FrameworkMapping.Article14Mapping.SubsectionEvidence
                                                        .newBuilder()
                                                        .addOversightEventHashes(
                                                                ByteString.copyFrom(eventHash))
                                                        .build())
                                        .setUnboundOversightCount(1)
                                        .build())
                        .build();
        AiEvidenceCoverageReport report;
        try {
            report =
                    bareReport().frameworkMapping(fm).build().toBuilder()
                            .setAttestation(
                                    AiEvidenceCoverageReportSigner.sign(
                                            bareReport().frameworkMapping(fm).build(),
                                            kp.getPrivate(),
                                            fingerprint))
                            .build();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        RenderedAiEvidenceCoverageReport rendered = new RenderedAiEvidenceCoverageReport(report);
        String html = htmlString(rendered);
        String md = mdString(rendered);

        // First 8 bytes of the event hash, expected in the rendered output as a hex prefix.
        String expectedPrefix = "ab" + "aa" + "a9" + "a8" + "a7" + "a6" + "a5" + "a4";
        assertTrue(
                html.contains("Human-oversight verified"),
                "HTML MUST surface the human-oversight-verified section heading when mapping"
                        + " present (Phase 0 rename)");
        assertTrue(
                html.contains("oversight-bound"),
                "HTML MUST list covered subsection oversight-bound");
        assertTrue(
                html.contains(expectedPrefix),
                "HTML MUST render the evidence-hash prefix the prospect spot-checks against"
                        + " WASM verify_oversight_binding — got HTML : "
                        + html);
        assertTrue(
                html.contains("UNBOUND"),
                "HTML MUST surface unbound-oversight gap count distinctly from coverage");
        assertTrue(
                md.contains("### Human-oversight verified"),
                "MD MUST surface the human-oversight-verified section heading (Phase 0 rename)");
        assertTrue(md.contains("oversight-bound"));
        assertTrue(md.contains(expectedPrefix));
        assertTrue(md.contains("UNBOUND"), "MD MUST surface unbound-oversight gap count");
    }

    // ------------------------------------------------------------------
    // Sample data
    // ------------------------------------------------------------------

    private static AiEvidenceCoverageReport signedRichReport() throws Exception {
        AiEvidenceCoverageReport unsigned =
                bareReport()
                        .privacyMode("auditor")
                        .operationalSummary(richSummary())
                        .representativeSample(richSample())
                        .tsaCoverage(richTsaCoverage())
                        .frameworkMapping(richFrameworkMapping())
                        .build();
        Attestation att =
                AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        return unsigned.toBuilder().setAttestation(att).build();
    }

    private static AiEvidenceCoverageBuilder bareReport() {
        return new AiEvidenceCoverageBuilder()
                .producerId("acme-payments")
                .producerKeyFingerprint(fingerprint)
                .period(1_700_000_000_000L, 1_710_000_000_000L)
                .generatedAtHlc(1_711_000_000_000L)
                .generatedByOperatorPseudonym("a".repeat(64))
                .verdict(verdict("12.1", "COVERED", "Chain emission"))
                .verdict(verdict("12.2a", "PARTIAL", "OperatorIdentity present 80%"))
                .verdict(verdict("12.2b", "GAP", "No dataset reference"));
    }

    private static ArticleVerdict verdict(String ref, String v, String mech) {
        return ArticleVerdict.newBuilder()
                .setArticleReference(ref)
                .setVerdict(v)
                .setMechanism(mech)
                .setEventsCount(10)
                .build();
    }

    private static OperationalSummary richSummary() {
        return OperationalSummary.newBuilder()
                .setTotalEvents(1000L)
                .addCountsByEventType(
                        OperationalSummary.EventTypeCount.newBuilder()
                                .setEventType("aa".repeat(32))
                                .setCount(900L)
                                .build())
                .setOversightCoverageRate(0.45)
                .addRiskIndicators(
                        OperationalSummary.RiskIndicator.newBuilder()
                                .setIndicatorType("decisions_without_oversight")
                                .setCount(550L)
                                .addSampleEventHashes(ByteString.copyFrom(fill32((byte) 0x99)))
                                .build())
                .build();
    }

    private static RepresentativeSample richSample() {
        return RepresentativeSample.newBuilder()
                .setSamplingStrategy("most_recent")
                .setSampleSize(1)
                .addSamples(
                        RepresentativeSample.SampleDecision.newBuilder()
                                .setChainSeq(999L)
                                .setEventHash(ByteString.copyFrom(fill32((byte) 0xAB)))
                                .setTimestampIso("2026-05-20T12:34:56Z")
                                .setActor(
                                        Actor.newBuilder()
                                                .setType("ai_system")
                                                .setId("fraud-scorer")
                                                .setVersion("3.2.0")
                                                .build())
                                .setSubject(
                                        Subject.newBuilder()
                                                .setType("transaction")
                                                .setPseudonymizedId("hmac-abc")
                                                .build())
                                .setDecision(
                                        Decision.newBuilder()
                                                .setSelectedOption("approved")
                                                .setConfidence(0.94)
                                                .build())
                                .build())
                .build();
    }

    private static TsaCoverage richTsaCoverage() {
        return TsaCoverage.newBuilder()
                .setAnchorCount(30)
                .setCadence("daily")
                .setCoverageFraction(1.0)
                .setMaxEventToFirstAnchorGapMillis(3_600_000L)
                .build();
    }

    private static FrameworkMapping richFrameworkMapping() {
        return FrameworkMapping.newBuilder()
                .setEuAiAct(
                        FrameworkMapping.Article12Mapping.newBuilder()
                                .addSubsectionsCovered("12.1")
                                .addEventsPerSubsection(50)
                                .build())
                .build();
    }

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static String htmlString(RenderedAiEvidenceCoverageReport r) {
        return new String(AiEvidenceCoverageHtmlRenderer.render(r), StandardCharsets.UTF_8);
    }

    private static String mdString(RenderedAiEvidenceCoverageReport r) {
        return new String(AiEvidenceCoverageMarkdownRenderer.render(r), StandardCharsets.UTF_8);
    }
}
