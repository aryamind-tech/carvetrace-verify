/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.ModelRegistrationSummary;
import com.carvetrace.protocol.report.proto.Attestation;
import com.google.protobuf.ByteString;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class AnnexIvSupplementSignerVerifierTest {

    private static KeyPair kp;
    private static byte[] fingerprint;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = MessageDigest.getInstance("SHA-256").digest(kp.getPublic().getEncoded());
    }

    private static AnnexIvAuditTrailSupplement sample() {
        return new AnnexIvSupplementBuilder()
                .supplementId("supp-2024-q1")
                .generatedAt(1715817600000L, "2026-05-16T00:00:00Z")
                .period(
                        1711843200000L,
                        1714521600000L,
                        "2026-03-30T00:00:00Z",
                        "2026-05-01T00:00:00Z")
                .producerContext(
                        "acme-payments",
                        "Acme Payments",
                        "acme-finance-eu",
                        7,
                        fingerprint,
                        "postgres-prod")
                .modelsInPeriod(
                        List.of(
                                ModelRegistrationSummary.newBuilder()
                                        .setModelId("credit-scoring-v3")
                                        .setModelVersion("3.4.1")
                                        .setApplicableToDomain("essential_services")
                                        .setRegistrationStatus("ACTIVE")
                                        .build()))
                .auditTrail(
                        AuditTrailIntegrity.newBuilder()
                                .setRangeMerkleRoot(ByteString.copyFrom(new byte[32]))
                                .setRangeFirstSeq(0)
                                .setRangeLastSeq(99)
                                .setIntegrityVerdict("VERIFIED")
                                .build())
                .build();
    }

    @Test
    void honest_sign_then_verify_succeeds() throws Exception {
        AnnexIvAuditTrailSupplement unsigned = sample();
        Attestation att = AnnexIvSupplementSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        AnnexIvAuditTrailSupplement signed = unsigned.toBuilder().setAttestation(att).build();
        AnnexIvSupplementVerifier.Result res =
                AnnexIvSupplementVerifier.verify(signed, kp.getPublic());
        assertTrue(res.ok(), () -> "honest supplement MUST verify: " + res);
    }

    @Test
    void unsigned_supplement_is_refused() {
        AnnexIvSupplementVerifier.Result res =
                AnnexIvSupplementVerifier.verify(sample(), kp.getPublic());
        assertFalse(res.ok());
        assertEquals(AnnexIvSupplementVerifier.Reason.ATTESTATION_MISSING, res.reason());
    }

    @Test
    void tampered_after_signing_is_detected() throws Exception {
        AnnexIvAuditTrailSupplement unsigned = sample();
        Attestation att = AnnexIvSupplementSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        AnnexIvAuditTrailSupplement signed = unsigned.toBuilder().setAttestation(att).build();
        // Attacker swaps the operator org id.
        AnnexIvAuditTrailSupplement modified =
                signed.toBuilder().setOperatorOrgId("evil-corp").build();
        AnnexIvSupplementVerifier.Result res =
                AnnexIvSupplementVerifier.verify(modified, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(AnnexIvSupplementVerifier.Reason.CANONICAL_HASH_MISMATCH, res.reason());
    }

    @Test
    void wrong_public_key_detected() throws Exception {
        AnnexIvAuditTrailSupplement unsigned = sample();
        Attestation att = AnnexIvSupplementSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        AnnexIvAuditTrailSupplement signed = unsigned.toBuilder().setAttestation(att).build();
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair other = g.generateKeyPair();
        AnnexIvSupplementVerifier.Result res =
                AnnexIvSupplementVerifier.verify(signed, other.getPublic());
        assertFalse(res.ok());
        assertEquals(AnnexIvSupplementVerifier.Reason.FINGERPRINT_MISMATCH, res.reason());
    }

    @Test
    void parent_canonical_hash_binding_signed() throws Exception {
        // Same supplement signed twice — once standalone, once with parent — MUST produce
        // different signatures (the parent hash is in the signed payload).
        AnnexIvAuditTrailSupplement standalone = sample();
        AnnexIvAuditTrailSupplement bound =
                sample().toBuilder()
                        .setParentCanonicalHash(ByteString.copyFrom(new byte[32]))
                        .build();
        Attestation a1 = AnnexIvSupplementSigner.sign(standalone, kp.getPrivate(), fingerprint);
        Attestation a2 = AnnexIvSupplementSigner.sign(bound, kp.getPrivate(), fingerprint);
        // Canonical hashes also differ because parent_canonical_hash is part of the
        // serialised supplement, but the signed payload binds them separately.
        assertFalse(
                a1.getSignature().equals(a2.getSignature()),
                "binding to a parent CanonicalReport MUST flip the signature");
    }

    @Test
    void deterministic_serialization_property() {
        AnnexIvAuditTrailSupplement a =
                new AnnexIvSupplementBuilder()
                        .supplementId("s")
                        .generatedAt(1, "")
                        .period(0, 0, "", "")
                        .producerContext("p", "", "", 0, new byte[32], "")
                        .build();
        AnnexIvAuditTrailSupplement b =
                new AnnexIvSupplementBuilder()
                        .producerContext("p", "", "", 0, new byte[32], "")
                        .period(0, 0, "", "")
                        .generatedAt(1, "")
                        .supplementId("s")
                        .build();
        assertArrayEquals(
                AnnexIvSupplementSerializer.serializeForSigning(a),
                AnnexIvSupplementSerializer.serializeForSigning(b));
    }

    @Test
    void unknown_schema_version_rejected() throws Exception {
        AnnexIvAuditTrailSupplement evil =
                sample().toBuilder().setSchemaVersion("evil-v999").build();
        Attestation att = AnnexIvSupplementSigner.sign(evil, kp.getPrivate(), fingerprint);
        AnnexIvAuditTrailSupplement signed = evil.toBuilder().setAttestation(att).build();
        AnnexIvSupplementVerifier.Result res =
                AnnexIvSupplementVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(AnnexIvSupplementVerifier.Reason.SCHEMA_VERSION_UNKNOWN, res.reason());
    }
}
