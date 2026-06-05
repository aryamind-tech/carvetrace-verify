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

class AiEvidenceCoverageRoundtripTest {

    private static KeyPair p256() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    private static byte[] fingerprint(PublicKey pub) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
    }

    private static AiEvidenceCoverageReport buildAllCovered(byte[] fp) {
        AiEvidenceCoverageBuilder b =
                new AiEvidenceCoverageBuilder()
                        .producerId("acme-prod")
                        .producerKeyFingerprint(fp)
                        .period(1_700_000_000L, 1_710_000_000L)
                        .generatedAtHlc(1_711_000_000L);
        for (String a : AiEvidenceCoverageBuilder.ALL_ARTICLES) {
            b.verdict(
                    ArticleVerdict.newBuilder()
                            .setArticleReference(a)
                            .setVerdict("COVERED")
                            .setMechanism("test mechanism for " + a)
                            .setEventsCount(10)
                            .build());
        }
        return b.build();
    }

    @Test
    void all_covered_yields_overall_covered_and_correct_counts() throws Exception {
        // CARVETRACE.FORGEABILITY Phase F3 (2026-06-04) — bump the pinned cardinality
        // from 7 to 8. AiEvidenceCoverageBuilder.ALL_ARTICLES gained "14" (binding-
        // gated human oversight, Article14Audit) in Phase U2 ; this test iterates the
        // canonical list to build verdicts, so the total = ALL_ARTICLES.size().
        KeyPair kp = p256();
        AiEvidenceCoverageReport r = buildAllCovered(fingerprint(kp.getPublic()));
        assertEquals("COVERED", r.getOverallStatus());
        assertEquals(AiEvidenceCoverageBuilder.ALL_ARTICLES.size(), r.getArticlesCoveredCount());
        assertEquals(AiEvidenceCoverageBuilder.ALL_ARTICLES.size(), r.getArticlesTotalCount());
    }

    @Test
    void one_gap_yields_overall_partial() throws Exception {
        // CARVETRACE.LAW_INDEPENDENCE Phase D3 — pre-D3 the builder set overall = "GAP"
        // whenever ANY capability was GAP, even with 6/7 covered. That headline contradicted
        // the body table. Post-D3 : some covered + some gaps → PARTIAL ; only zero covered →
        // GAP.
        KeyPair kp = p256();
        AiEvidenceCoverageBuilder b =
                new AiEvidenceCoverageBuilder()
                        .producerId("acme-prod")
                        .producerKeyFingerprint(fingerprint(kp.getPublic()))
                        .period(1L, 2L)
                        .generatedAtHlc(3L);
        for (int i = 0; i < 6; i++) {
            b.verdict(
                    ArticleVerdict.newBuilder()
                            .setArticleReference("12." + i)
                            .setVerdict("COVERED")
                            .build());
        }
        b.verdict(
                ArticleVerdict.newBuilder().setArticleReference("12.4").setVerdict("GAP").build());
        AiEvidenceCoverageReport r = b.build();
        assertEquals("PARTIAL", r.getOverallStatus());
        assertEquals(6, r.getArticlesCoveredCount());
        assertEquals(7, r.getArticlesTotalCount());
    }

    @Test
    void sign_then_verify_succeeds() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());
        AiEvidenceCoverageReport unsigned = buildAllCovered(fp);
        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();
        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(signed, kp.getPublic());
        assertTrue(res.ok(), () -> "verify failed : " + res.reason() + " " + res.detail());
    }

    @Test
    void tampered_period_fails_verify() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());
        AiEvidenceCoverageReport unsigned = buildAllCovered(fp);
        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();
        AiEvidenceCoverageReport tampered = signed.toBuilder().setPeriodFromHlc(99L).build();
        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(tampered, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(AiEvidenceCoverageReportVerifier.Reason.CANONICAL_HASH_MISMATCH, res.reason());
    }

    @Test
    void missing_attestation_fails_verify() throws Exception {
        KeyPair kp = p256();
        AiEvidenceCoverageReport r = buildAllCovered(fingerprint(kp.getPublic()));
        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(r, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(AiEvidenceCoverageReportVerifier.Reason.ATTESTATION_MISSING, res.reason());
    }

    @Test
    void wrong_schema_version_fails_verify() throws Exception {
        // CARVETRACE.V04.REBRAND Phase 1 G3 — the schema_version string
        // "carvetrace.article-12-coverage.v999" matches the CarveTrace-future
        // heuristic (carvetrace.<slug>.v<digits>) so the verifier returns
        // SCHEMA_VERSION_NEWER_THAN_VERIFIER, not SCHEMA_VERSION_UNKNOWN.
        // The intent of this test — "refuse a schema_version we don't recognise" —
        // is unchanged ; only the failure-classification code is more precise now.
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());
        AiEvidenceCoverageReport unsigned = buildAllCovered(fp);
        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        AiEvidenceCoverageReport signed =
                unsigned.toBuilder()
                        .setAttestation(att)
                        .setSchemaVersion("carvetrace.article-12-coverage.v999")
                        .build();
        AiEvidenceCoverageReportVerifier.Result res =
                AiEvidenceCoverageReportVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(
                AiEvidenceCoverageReportVerifier.Reason.SCHEMA_VERSION_NEWER_THAN_VERIFIER,
                res.reason());
    }

    @Test
    void schema_version_constant_is_v1() {
        assertEquals(
                "carvetrace.article-12-coverage.v1",
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSION);
    }

    @Test
    void roundtrip_proto_serialise() throws Exception {
        // Phase F3 — see all_covered_yields_overall_covered_and_correct_counts for the
        // 7 → 8 rationale. Use the canonical list size so future additions don't drift.
        AiEvidenceCoverageReport r = buildAllCovered(new byte[32]);
        AiEvidenceCoverageReport decoded = AiEvidenceCoverageReport.parseFrom(r.toByteArray());
        assertEquals(r, decoded);
        assertEquals(
                AiEvidenceCoverageBuilder.ALL_ARTICLES.size(), decoded.getArticleVerdictsCount());
    }
}
