/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.rebrand;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.verify.annex_iv.AiDecisionAuditSigner;
import com.carvetrace.verify.annex_iv.AiDecisionAuditVerifier;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSigner;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportVerifier;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.REBRAND patch P3.B — both verifiers expose a v0.4-generic-proto-type overload that
 * delegates to the legacy-proto-type call. Removes the API asymmetry where signer accepts the v0.4
 * type (via P3.A) but verifier rejects it.
 */
class P3bVerifierOverloadTest {

    @Test
    void aievidence_verifier_overload_delegates_to_legacy_typed_call() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        Article12CoverageReport unsigned =
                Article12CoverageReport.newBuilder()
                        .setSchemaVersion(
                                AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_LEGACY_V03)
                        .setProducerId("acme")
                        .setPeriodFromHlc(1_700_000_000L)
                        .setPeriodToHlc(1_710_000_000L)
                        .setGeneratedAtHlc(1_711_000_000L)
                        .build();
        Attestation att = AiEvidenceCoverageReportSigner.sign(unsigned, kp.getPrivate(), fp);
        Article12CoverageReport signedLegacy = unsigned.toBuilder().setAttestation(att).build();

        // Same bytes parsed through the v0.4 proto type.
        AiEvidenceCoverageReport signedV04 =
                AiEvidenceCoverageReport.parseFrom(signedLegacy.toByteArray());

        // Both verify calls MUST return identical Result.
        AiEvidenceCoverageReportVerifier.Result viaLegacy =
                AiEvidenceCoverageReportVerifier.verify(signedLegacy, kp.getPublic());
        AiEvidenceCoverageReportVerifier.Result viaNew =
                AiEvidenceCoverageReportVerifier.verify(signedV04, kp.getPublic());

        assertTrue(viaLegacy.ok(), "legacy-typed verify must succeed");
        assertTrue(viaNew.ok(), "v0.4-typed verify must succeed (P3.B overload)");
        assertEquals(viaLegacy.reason(), viaNew.reason());
    }

    @Test
    void aidecisionaudit_verifier_overload_delegates_to_legacy_typed_call() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        AnnexIvAuditTrailSupplement unsigned =
                AnnexIvAuditTrailSupplement.newBuilder()
                        .setSchemaVersion(AiDecisionAuditVerifier.SCHEMA_VERSION_LEGACY_V03)
                        .setSupplementId("acme-2026-Q1")
                        .setGeneratedAtHlc(1_711_000_000L)
                        .build();
        Attestation att = AiDecisionAuditSigner.sign(unsigned, kp.getPrivate(), fp);
        AnnexIvAuditTrailSupplement signedLegacy = unsigned.toBuilder().setAttestation(att).build();
        AiDecisionAuditReport signedV04 =
                AiDecisionAuditReport.parseFrom(signedLegacy.toByteArray());

        AiDecisionAuditVerifier.Result viaLegacy =
                AiDecisionAuditVerifier.verify(signedLegacy, kp.getPublic());
        AiDecisionAuditVerifier.Result viaNew =
                AiDecisionAuditVerifier.verify(signedV04, kp.getPublic());

        assertTrue(viaLegacy.ok(), "legacy-typed verify must succeed");
        assertTrue(viaNew.ok(), "v0.4-typed verify must succeed (P3.B overload)");
        assertEquals(viaLegacy.reason(), viaNew.reason());
    }

    private static KeyPair p256() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    private static byte[] fingerprint(PublicKey pub) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
    }
}
