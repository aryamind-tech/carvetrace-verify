/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.report.proto.Attestation;
import com.google.protobuf.ByteString;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.REBRAND_TO_AI_EVIDENCE_PLATFORM — Phase 1 G4 mirror of {@code
 * com.carvetrace.verify.article12.SchemaVersionAllowSetTest} for the AUDIT-shape verifier.
 *
 * <p>Six tests, symmetric to the COVERAGE side : v0.3 legacy verifies, v0.4 verifies, unknown
 * non-CarveTrace prefix is refused as UNKNOWN, future-CarveTrace prefix is refused as
 * NEWER_THAN_VERIFIER with Maven Central guidance, and the allow-set contract is pinned.
 */
class AiDecisionAuditSchemaVersionAllowSetTest {

    @Test
    void builder_emits_v04_schema_version_by_default() throws Exception {
        // CARVETRACE.V04.RICH_REPORTS Phase 3 (B1) — pin the audit-shape builder default.
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());
        AiDecisionAuditReport unsigned = buildSampleSupplement(fp);
        assertEquals(
                AiDecisionAuditVerifier.SCHEMA_VERSION_V04,
                unsigned.getSchemaVersion(),
                "builder default MUST be the v0.4 schema_version (B1)");
    }

    @Test
    void v03_legacy_schema_version_verifies_under_v04_verifier() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        // The v0.4 builder defaults to the v0.4 schema_version (B1 in RICH_REPORTS
        // Phase 3) ; override to legacy to simulate an at-rest v0.3 supplement.
        AiDecisionAuditReport unsigned =
                buildSampleSupplement(fp).toBuilder()
                        .setSchemaVersion(AiDecisionAuditVerifier.SCHEMA_VERSION_LEGACY_V03)
                        .build();
        assertEquals(
                AiDecisionAuditVerifier.SCHEMA_VERSION_LEGACY_V03,
                unsigned.getSchemaVersion(),
                "explicit override must persist into the unsigned supplement");

        Attestation att = AiDecisionAuditSigner.sign(unsigned, kp.getPrivate(), fp);
        AiDecisionAuditReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiDecisionAuditReport reloaded = AiDecisionAuditReport.parseFrom(signed.toByteArray());

        AiDecisionAuditVerifier.Result res =
                AiDecisionAuditVerifier.verify(reloaded, kp.getPublic());
        assertTrue(
                res.ok(),
                () ->
                        "v0.3-shape signed supplement MUST verify under v0.4 verifier ; got "
                                + res.reason()
                                + " : "
                                + res.detail());
        assertEquals(AiDecisionAuditVerifier.Reason.VERIFIED, res.reason());
    }

    @Test
    void v04_schema_version_verifies_under_v04_verifier() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        AiDecisionAuditReport unsigned =
                buildSampleSupplement(fp).toBuilder()
                        .setSchemaVersion(AiDecisionAuditVerifier.SCHEMA_VERSION_V04)
                        .build();
        Attestation att = AiDecisionAuditSigner.sign(unsigned, kp.getPrivate(), fp);
        AiDecisionAuditReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiDecisionAuditReport reloaded = AiDecisionAuditReport.parseFrom(signed.toByteArray());

        AiDecisionAuditVerifier.Result res =
                AiDecisionAuditVerifier.verify(reloaded, kp.getPublic());
        assertTrue(
                res.ok(),
                () ->
                        "v0.4-shape signed supplement MUST verify under v0.4 verifier ; got "
                                + res.reason()
                                + " : "
                                + res.detail());
        assertEquals(AiDecisionAuditVerifier.Reason.VERIFIED, res.reason());
    }

    @Test
    void unknown_non_carvetrace_schema_version_is_refused_as_unknown() throws Exception {
        // Bogus non-CarveTrace prefix → UNKNOWN (forgery suspicion).
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        AiDecisionAuditReport unsigned =
                buildSampleSupplement(fp).toBuilder()
                        .setSchemaVersion("definitely-not-carvetrace.bogus.v1")
                        .build();
        Attestation att = AiDecisionAuditSigner.sign(unsigned, kp.getPrivate(), fp);
        AiDecisionAuditReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiDecisionAuditVerifier.Result res = AiDecisionAuditVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok(), "verifier must refuse unknown schema_version");
        assertEquals(AiDecisionAuditVerifier.Reason.SCHEMA_VERSION_UNKNOWN, res.reason());
        assertTrue(
                res.detail().contains("forged or corrupted"),
                "error message must surface forgery/corruption suspicion explicitly");
    }

    @Test
    void future_carvetrace_schema_version_returns_newer_than_verifier() throws Exception {
        // Schema_version that LOOKS like a future CarveTrace version → NEWER_THAN_VERIFIER
        // with actionable upgrade guidance.
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        AiDecisionAuditReport unsigned =
                buildSampleSupplement(fp).toBuilder()
                        .setSchemaVersion("carvetrace.audit-shape-future.v9")
                        .build();
        Attestation att = AiDecisionAuditSigner.sign(unsigned, kp.getPrivate(), fp);
        AiDecisionAuditReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiDecisionAuditVerifier.Result res = AiDecisionAuditVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(
                AiDecisionAuditVerifier.Reason.SCHEMA_VERSION_NEWER_THAN_VERIFIER,
                res.reason(),
                "future-looking CarveTrace string must classify as NEWER_THAN_VERIFIER");
        assertTrue(
                res.detail().contains("Maven Central"),
                "error message must point operator at Maven Central upgrade path");
        assertTrue(
                res.detail().contains("carvetrace-verify"),
                "error message must name the artifactId");
    }

    @Test
    void non_carvetrace_schema_version_returns_unknown_not_newer() throws Exception {
        // Explicit distinct check — duplicates
        // unknown_non_carvetrace_schema_version_is_refused_as_unknown
        // intentionally with a different forged string to catch heuristic edge cases.
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        AiDecisionAuditReport unsigned =
                buildSampleSupplement(fp).toBuilder()
                        .setSchemaVersion("attacker.forged.v1")
                        .build();
        Attestation att = AiDecisionAuditSigner.sign(unsigned, kp.getPrivate(), fp);
        AiDecisionAuditReport signed = unsigned.toBuilder().setAttestation(att).build();

        AiDecisionAuditVerifier.Result res = AiDecisionAuditVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(
                AiDecisionAuditVerifier.Reason.SCHEMA_VERSION_UNKNOWN,
                res.reason(),
                "non-CarveTrace prefix must classify as UNKNOWN (forgery), not NEWER (version)");
    }

    @Test
    void schema_versions_allow_set_carries_exactly_both_strings() {
        // Defensive pin : same contract as the COVERAGE-shape allow-set.
        assertTrue(
                AiDecisionAuditVerifier.SCHEMA_VERSIONS.contains(
                        AiDecisionAuditVerifier.SCHEMA_VERSION_LEGACY_V03),
                "v0.3 schema_version MUST remain in the allow-set indefinitely");
        assertTrue(
                AiDecisionAuditVerifier.SCHEMA_VERSIONS.contains(
                        AiDecisionAuditVerifier.SCHEMA_VERSION_V04),
                "v0.4 schema_version MUST be in the allow-set");
        assertEquals(
                2,
                AiDecisionAuditVerifier.SCHEMA_VERSIONS.size(),
                "exactly two strings ; adding a third needs a deliberate v0.5 decision");
    }

    // ---- scaffolding ----

    private static KeyPair p256() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    private static byte[] fingerprint(PublicKey pub) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
    }

    private static AiDecisionAuditReport buildSampleSupplement(byte[] fp) {
        // The AiDecisionAuditBuilder requires oversight + audit-trail + inference stats.
        // We construct a minimal but valid supplement so the verifier exercises the full
        // schema_version path. The structural integrity check is exercised elsewhere.
        return new AiDecisionAuditBuilder()
                .supplementId("acme-payments-2026-Q1")
                .generatedAt(1_711_000_000L, "2026-04-04T01:46:40Z")
                .period(
                        1_700_000_000L,
                        1_710_000_000L,
                        "2026-03-21T15:33:20Z",
                        "2026-03-21T15:33:20Z")
                .producerContext("acme-payments", "Acme Payments", "acme-org", 0, fp, "postgres")
                .oversightStats(
                        HumanOversightStatistics.newBuilder()
                                .setTotalInferencesInPeriod(100)
                                .setInferencesWithOversight(10)
                                .setOversightRatioPercent(10.0)
                                .build())
                .auditTrail(
                        AuditTrailIntegrity.newBuilder()
                                .setRangeMerkleRoot(ByteString.copyFrom(new byte[32]))
                                .setChainRootAtGeneration(ByteString.copyFrom(new byte[32]))
                                .setTotalEventsInPeriod(100)
                                .setIntegrityVerdict("VERIFIED")
                                .build())
                .inferenceStats(
                        InferenceStatistics.newBuilder()
                                .setTotalInferences(100)
                                .setAvgConfidenceScore(0.9)
                                .build())
                .build();
    }
}
