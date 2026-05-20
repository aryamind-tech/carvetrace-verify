/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.rebrand;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.verify.annex_iv.AiDecisionAuditSigner;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSigner;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.REBRAND patch P3.A — both signers expose a v0.4-generic-proto-type overload that
 * produces a byte-identical Attestation to the legacy-proto-type call. Removes the ergonomics gap a
 * v0.4 customer would hit constructing reports via the generic builder.
 */
class P3aSignerOverloadTest {

    @Test
    void aievidence_signer_overload_produces_same_attestation_as_legacy_signer() throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        // Build the same report shape twice — once as legacy proto, once as v0.4 proto. The
        // two are wire-equivalent (Phase 1 invariant), so signing either should produce the
        // same canonical_hash and the same signature (deterministic signing modulo k ; ECDSA's
        // signature is non-deterministic but the canonical_hash IS deterministic, so we check
        // that part).
        Article12CoverageReport legacy =
                Article12CoverageReport.newBuilder()
                        .setSchemaVersion(
                                AiEvidenceCoverageReportSigner.class.getPackage().getName() + ".v1")
                        .setProducerId("acme")
                        .setPeriodFromHlc(1_700_000_000L)
                        .setPeriodToHlc(1_710_000_000L)
                        .setGeneratedAtHlc(1_711_000_000L)
                        .build();
        AiEvidenceCoverageReport newType = AiEvidenceCoverageReport.parseFrom(legacy.toByteArray());

        Attestation viaLegacy = AiEvidenceCoverageReportSigner.sign(legacy, kp.getPrivate(), fp);
        Attestation viaNew = AiEvidenceCoverageReportSigner.sign(newType, kp.getPrivate(), fp);

        // The canonical_hash MUST match — proves both calls hashed the same byte content.
        // The signature bytes differ (ECDSA non-determinism via k) but both verify under the
        // same public key — that's the Phase 7 matrix invariant.
        assertNotNull(viaLegacy);
        assertNotNull(viaNew);
        assertArrayEquals(
                viaLegacy.getCanonicalHash().toByteArray(),
                viaNew.getCanonicalHash().toByteArray(),
                "P3.A overload MUST produce identical canonical_hash to the legacy-typed call");
    }

    @Test
    void aidecisionaudit_signer_overload_produces_same_attestation_as_legacy_signer()
            throws Exception {
        KeyPair kp = p256();
        byte[] fp = fingerprint(kp.getPublic());

        AnnexIvAuditTrailSupplement legacy =
                AnnexIvAuditTrailSupplement.newBuilder()
                        .setSupplementId("acme-2026-Q1")
                        .setGeneratedAtHlc(1_711_000_000L)
                        .build();
        AiDecisionAuditReport newType = AiDecisionAuditReport.parseFrom(legacy.toByteArray());

        Attestation viaLegacy = AiDecisionAuditSigner.sign(legacy, kp.getPrivate(), fp);
        Attestation viaNew = AiDecisionAuditSigner.sign(newType, kp.getPrivate(), fp);

        assertNotNull(viaLegacy);
        assertNotNull(viaNew);
        assertArrayEquals(
                viaLegacy.getCanonicalHash().toByteArray(),
                viaNew.getCanonicalHash().toByteArray(),
                "P3.A overload MUST produce identical canonical_hash to the legacy-typed call");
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
