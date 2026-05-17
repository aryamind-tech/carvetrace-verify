/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.carvetrace.protocol.tamper.proto.TamperType;
import com.google.protobuf.ByteString;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class TamperReportSignerVerifierTest {

    private static KeyPair kp;
    private static byte[] fingerprint;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = MessageDigest.getInstance("SHA-256").digest(kp.getPublic().getEncoded());
    }

    private static TamperReport sampleReport() {
        return TamperReport.newBuilder()
                .setSchemaVersion("carvetrace.tamper-report.v1")
                .setGeneratedAtHlc(1715817600000L)
                .setProducerId("acme")
                .setType(TamperType.TAMPER_CHAIN_LINK_BROKEN)
                .setFirstDivergenceSeq(42)
                .setActualParentHash(ByteString.copyFrom(new byte[32]))
                .setExpectedParentHash(ByteString.copyFrom(new byte[32]))
                .setDivergenceReason("event 42 parent_hash mismatch")
                .setAxisAttribution("chain_integrity")
                .build();
    }

    @Test
    void honest_sign_then_verify_succeeds() throws Exception {
        TamperReport unsigned = sampleReport();
        Attestation att = TamperReportSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        TamperReport signed = unsigned.toBuilder().setAttestation(att).build();
        TamperReportVerifier.Result res = TamperReportVerifier.verify(signed, kp.getPublic());
        assertTrue(res.ok(), () -> "honest signed report MUST verify: " + res);
        assertEquals(TamperReportVerifier.Reason.VERIFIED, res.reason());
    }

    @Test
    void unsigned_report_is_refused() {
        // Refusing to "verify" an unsigned report is essential — an attacker that controls the
        // unsigned bytes could otherwise produce arbitrary alerts that look authentic.
        TamperReport unsigned = sampleReport();
        TamperReportVerifier.Result res = TamperReportVerifier.verify(unsigned, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(TamperReportVerifier.Reason.ATTESTATION_MISSING, res.reason());
    }

    @Test
    void tampered_after_signing_is_detected() throws Exception {
        TamperReport unsigned = sampleReport();
        Attestation att = TamperReportSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        TamperReport signed = unsigned.toBuilder().setAttestation(att).build();
        // An attacker edits the divergence reason post-signing.
        TamperReport modified = signed.toBuilder().setDivergenceReason("no problem here").build();
        TamperReportVerifier.Result res = TamperReportVerifier.verify(modified, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(TamperReportVerifier.Reason.CANONICAL_HASH_MISMATCH, res.reason());
    }

    @Test
    void wrong_public_key_fingerprint_is_detected() throws Exception {
        TamperReport unsigned = sampleReport();
        Attestation att = TamperReportSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        TamperReport signed = unsigned.toBuilder().setAttestation(att).build();
        // Verifier supplies a DIFFERENT key.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair other = g.generateKeyPair();
        TamperReportVerifier.Result res = TamperReportVerifier.verify(signed, other.getPublic());
        assertFalse(res.ok());
        assertEquals(TamperReportVerifier.Reason.FINGERPRINT_MISMATCH, res.reason());
    }

    @Test
    void unknown_schema_version_is_rejected() throws Exception {
        TamperReport unsigned = sampleReport().toBuilder().setSchemaVersion("v999").build();
        Attestation att = TamperReportSigner.sign(unsigned, kp.getPrivate(), fingerprint);
        TamperReport signed = unsigned.toBuilder().setAttestation(att).build();
        TamperReportVerifier.Result res = TamperReportVerifier.verify(signed, kp.getPublic());
        assertFalse(res.ok());
        assertEquals(TamperReportVerifier.Reason.SCHEMA_VERSION_UNKNOWN, res.reason());
    }

    @Test
    void deterministic_serialization_property() {
        // Two builds in different orders produce byte-identical canonical bytes — exactly the
        // property the report-side serializer relies on.
        TamperReport a =
                TamperReport.newBuilder()
                        .setSchemaVersion("carvetrace.tamper-report.v1")
                        .setProducerId("p")
                        .setFirstDivergenceSeq(5)
                        .build();
        TamperReport b =
                TamperReport.newBuilder()
                        .setFirstDivergenceSeq(5)
                        .setProducerId("p")
                        .setSchemaVersion("carvetrace.tamper-report.v1")
                        .build();
        org.junit.jupiter.api.Assertions.assertArrayEquals(
                TamperReportSerializer.serializeForSigning(a),
                TamperReportSerializer.serializeForSigning(b));
    }
}
