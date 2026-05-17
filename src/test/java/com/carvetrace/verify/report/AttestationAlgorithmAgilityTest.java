/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * VCP.ALIGNMENT Axis 7 — algorithm-agility coverage. The new {@code signature_algorithm} field on
 * Attestation is set by the signer, validated by the verifier, and refused when unknown — the seam
 * for a future PQC migration.
 */
class AttestationAlgorithmAgilityTest {

    private static KeyPair kp;
    private static byte[] fingerprint;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = AttestationSigner.fingerprintOf(kp.getPublic());
    }

    private static CanonicalReport sampleReport() {
        return new CanonicalReportBuilder()
                .generatedAtHlc(1715817600000L)
                .verdict(CanonicalReport.Verdict.VERIFIED)
                .period(1715731200000L, 1715817600000L)
                .counts(100L, 100L, 100L)
                .chainRoot(new byte[32])
                .producerKeyFingerprint(fingerprint)
                .build();
    }

    @Test
    void signer_sets_canonical_algorithm_identifier() throws Exception {
        CanonicalReport r = sampleReport();
        Attestation att =
                AttestationSigner.sign(r, kp.getPrivate(), fingerprint, r.getGeneratedAtHlc());
        assertEquals(AttestationSigner.SIG_ALG_ECDSA_P256_SHA256, att.getSignatureAlgorithm());
    }

    @Test
    void verifier_accepts_explicit_known_algorithm() throws Exception {
        CanonicalReport r = sampleReport();
        Attestation att =
                AttestationSigner.sign(r, kp.getPrivate(), fingerprint, r.getGeneratedAtHlc());
        AttestationVerifier.Result res = AttestationVerifier.verify(r, att, kp.getPublic());
        assertTrue(res.ok(), () -> "explicit ECDSA-P256-SHA256 MUST verify: " + res);
    }

    @Test
    void verifier_accepts_empty_algorithm_for_pre_axis7_backcompat() throws Exception {
        // A v0.1.1-era attestation (signature_algorithm field absent) MUST still verify —
        // we treat empty string as "today's default".
        CanonicalReport r = sampleReport();
        Attestation att =
                AttestationSigner.sign(r, kp.getPrivate(), fingerprint, r.getGeneratedAtHlc());
        Attestation noAlg = att.toBuilder().clearSignatureAlgorithm().build();
        AttestationVerifier.Result res = AttestationVerifier.verify(r, noAlg, kp.getPublic());
        assertTrue(res.ok(), () -> "empty signature_algorithm MUST verify for back-compat: " + res);
    }

    @Test
    void verifier_refuses_unknown_algorithm() throws Exception {
        CanonicalReport r = sampleReport();
        Attestation att =
                AttestationSigner.sign(r, kp.getPrivate(), fingerprint, r.getGeneratedAtHlc());
        Attestation futurePqc =
                att.toBuilder().setSignatureAlgorithm("DILITHIUM3-SHAKE256").build();
        AttestationVerifier.Result res = AttestationVerifier.verify(r, futurePqc, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(AttestationVerifier.Reason.SIGNATURE_ALGORITHM_UNKNOWN, res.reason());
    }

    @Test
    void verifier_refuses_typo_in_algorithm_identifier() throws Exception {
        CanonicalReport r = sampleReport();
        Attestation att =
                AttestationSigner.sign(r, kp.getPrivate(), fingerprint, r.getGeneratedAtHlc());
        Attestation typo = att.toBuilder().setSignatureAlgorithm("ECDSA-P256-SHA-256").build();
        AttestationVerifier.Result res = AttestationVerifier.verify(r, typo, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(AttestationVerifier.Reason.SIGNATURE_ALGORITHM_UNKNOWN, res.reason());
    }
}
