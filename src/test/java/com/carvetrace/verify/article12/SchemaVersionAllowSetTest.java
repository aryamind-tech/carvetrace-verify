/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.Attestation;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.REBRAND_TO_AI_EVIDENCE_PLATFORM — Phase 1.5.
 *
 * <p>The v0.4 verifier MUST accept both the legacy v0.3 {@code schema_version} string ({@code
 * "carvetrace.article-12-coverage.v1"}) and the new v0.4 string ({@code
 * "carvetrace.ai-evidence-coverage.v1"}). The two strings denote the same wire-format shape (the
 * proto messages share field numbers 1-14 — see {@code
 * com.carvetrace.protocol.rebrand.RebrandWireEquivalenceTest}). Already-signed v0.3 reports carry
 * the legacy string inside the bytes the producer signed, so a verifier that refuses the legacy
 * string would invalidate every existing signed v0.3 report.
 *
 * <p>This test exercises three paths through the verifier's {@code SCHEMA_VERSIONS} allow-set :
 *
 * <ol>
 *   <li>A v0.3-shape report (legacy schema_version, signed today with a fresh key) — VERIFIED.
 *   <li>A v0.4-shape report (new schema_version, same wire layout, signed today) — VERIFIED.
 *   <li>A report with an unknown schema_version string — SCHEMA_VERSION_UNKNOWN.
 * </ol>
 *
 * <p>Note on "real v0.3 fixture" : the {@code carvetrace-samples} repo does not yet carry a
 * persisted v0.3 signed report. When one is added (a future operator action), this test will be
 * extended with a fourth case that loads the bytes from disk and verifies them, catching any
 * regression that would break the proto-binary parse path against historical artefacts.
 */
class SchemaVersionAllowSetTest {

    @Test
    void builder_emits_v04_schema_version_by_default() throws Exception {
        // CARVETRACE.V04.RICH_REPORTS Phase 3 (B1) — pin the contract that the v0.4 builder
        // emits the v0.4 schema_version BY DEFAULT. A regression that silently flipped this
        // back to the legacy string would be invisible to the override-based tests below.
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());
        AiEvidenceCoverageReport unsigned = buildSampleReport(fp);
        assertEquals(
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_V04,
                unsigned.getSchemaVersion(),
                "builder default MUST be the v0.4 schema_version (B1)");
    }

    @Test
    void v03_legacy_schema_version_verifies_under_v04_verifier() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        // Build a report shaped exactly as a v0.3 producer would emit one. The v0.4
        // builder defaults to the v0.4 schema_version (B1 decision in RICH_REPORTS
        // Phase 3) ; we override to the legacy string explicitly to simulate an
        // at-rest v0.3 report being verified.
        AiEvidenceCoverageReport unsigned =
                buildSampleReport(fp).toBuilder()
                        .setSchemaVersion(
                                AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_LEGACY_V03)
                        .build();
        assertEquals(
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_LEGACY_V03,
                unsigned.getSchemaVersion(),
                "explicit override must persist into the unsigned report");

        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();

        // Serialize to bytes and reload — this mirrors what a v0.4 verifier does
        // when handed an at-rest v0.3 report on disk.
        AiEvidenceCoverageReport reloaded =
                AiEvidenceCoverageReport.parseFrom(signed.toByteArray());

        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(reloaded, kp.getPublic());
        assertTrue(
                res.ok(),
                () ->
                        "v0.3-shape signed report MUST verify under v0.4 verifier ; got "
                                + res.reason()
                                + " : "
                                + res.detail());
        assertEquals(AiEvidenceCoverageReportVerifier.Reason.OK, res.reason());
    }

    @Test
    void v04_schema_version_verifies_under_v04_verifier() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        // Same payload structure as the v0.3 path but with the v0.4 schema_version
        // string. Wire format is otherwise identical — proves the allow-set carries
        // both strings.
        AiEvidenceCoverageReport unsigned =
                buildSampleReport(fp).toBuilder()
                        .setSchemaVersion(AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_V04)
                        .build();
        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiEvidenceCoverageReport reloaded =
                AiEvidenceCoverageReport.parseFrom(signed.toByteArray());

        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(reloaded, kp.getPublic());
        assertTrue(
                res.ok(),
                () ->
                        "v0.4-shape signed report MUST verify under v0.4 verifier ; got "
                                + res.reason()
                                + " : "
                                + res.detail());
        assertEquals(AiEvidenceCoverageReportVerifier.Reason.OK, res.reason());
    }

    @Test
    void unknown_schema_version_is_refused() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        // Schema_version outside the allow-set — verifier MUST refuse before
        // attempting signature verification (defence-in-depth : never run crypto
        // against a payload shape we do not recognise). Uses a clearly-bogus
        // non-CarveTrace prefix so the heuristic in
        // future_carvetrace_schema_version_returns_newer_than_verifier does not
        // re-classify this case.
        AiEvidenceCoverageReport unsigned =
                buildSampleReport(fp).toBuilder()
                        .setSchemaVersion("definitely-not-carvetrace.bogus.v1")
                        .build();
        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok(), "verifier must refuse unknown schema_version");
        assertEquals(AiEvidenceCoverageReportVerifier.Reason.SCHEMA_VERSION_UNKNOWN, res.reason());
    }

    @Test
    void future_carvetrace_schema_version_returns_newer_than_verifier() throws Exception {
        // CARVETRACE.V04.REBRAND Phase 1 G3 — a schema_version string that LOOKS like a
        // plausible future CarveTrace version (matches carvetrace.<slug>.v<digits>) but is not
        // in the allow-set MUST surface SCHEMA_VERSION_NEWER_THAN_VERIFIER with actionable
        // "download newer verifier" guidance. This is the failure mode an operator running
        // an older v0.4 binary against a v0.5+ report will hit.
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());
        AiEvidenceCoverageReport unsigned =
                buildSampleReport(fp).toBuilder()
                        .setSchemaVersion("carvetrace.future-shape.v9")
                        .build();
        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(
                AiEvidenceCoverageReportVerifier.Reason.SCHEMA_VERSION_NEWER_THAN_VERIFIER,
                res.reason(),
                "future-looking CarveTrace string must be classified as NEWER_THAN_VERIFIER,"
                        + " not as UNKNOWN");
        assertTrue(
                res.detail().contains("Maven Central"),
                "error message must point operator at Maven Central upgrade path");
        assertTrue(
                res.detail().contains("carvetrace-verify"),
                "error message must name the artifactId");
    }

    @Test
    void non_carvetrace_schema_version_returns_unknown_not_newer() throws Exception {
        // CARVETRACE.V04.REBRAND Phase 1 G3 — a schema_version that does NOT match the
        // CarveTrace pattern is treated as a forgery / corruption signal, NOT a version
        // mismatch. The two paths produce different error messages so an operator can tell
        // the two failure modes apart without reading source.
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());
        AiEvidenceCoverageReport unsigned =
                buildSampleReport(fp).toBuilder().setSchemaVersion("attacker.forged.v1").build();
        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(
                AiEvidenceCoverageReportVerifier.Reason.SCHEMA_VERSION_UNKNOWN,
                res.reason(),
                "non-CarveTrace prefix must classify as UNKNOWN (forgery), not NEWER (version)");
        assertTrue(
                res.detail().contains("forged or corrupted"),
                "error message must surface the forgery/corruption suspicion explicitly");
    }

    @Test
    void schema_versions_allow_set_carries_exactly_both_strings() {
        // Defensive : a future refactor that drops either string would invalidate
        // either every v0.3 report (LEGACY_V03 gone) or every v0.4 report (V04
        // gone). This test pins the set's contract.
        assertTrue(
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSIONS.contains(
                        AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_LEGACY_V03),
                "v0.3 schema_version MUST remain in the allow-set indefinitely");
        assertTrue(
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSIONS.contains(
                        AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_V04),
                "v0.4 schema_version MUST be in the allow-set");
        assertEquals(
                2,
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSIONS.size(),
                "exactly two strings ; adding a third needs a deliberate v0.5 decision");
    }

    // ---- shared scaffolding ----

    private static KeyPair p256() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    private static byte[] fingerprint(PublicKey pub) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
    }

    private static AiEvidenceCoverageReport buildSampleReport(byte[] fp) {
        AiEvidenceCoverageBuilder b =
                new AiEvidenceCoverageBuilder()
                        .producerId("acme-payments")
                        .producerKeyFingerprint(fp)
                        .period(1_700_000_000L, 1_710_000_000L)
                        .generatedAtHlc(1_711_000_000L);
        for (String a : AiEvidenceCoverageBuilder.ALL_ARTICLES) {
            b.verdict(
                    ArticleVerdict.newBuilder()
                            .setArticleReference(a)
                            .setVerdict("COVERED")
                            .setMechanism("schema-version allow-set test mechanism for " + a)
                            .setEventsCount(10)
                            .build());
        }
        return b.build();
    }
}
