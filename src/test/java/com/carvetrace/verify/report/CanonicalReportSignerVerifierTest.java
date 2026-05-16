/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Anomaly;
import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.FieldDiff;
import com.google.protobuf.ByteString;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class CanonicalReportSignerVerifierTest {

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
                .carveDataSource("/var/lib/carvetrace/payments")
                .externalSource("jdbc:postgresql://db/payments")
                .sourceType("jdbc")
                .period(1715731200000L, 1715817600000L)
                .counts(1000L, 1000L, 1000L)
                .chainRoot(new byte[32])
                .producerKeyFingerprint(fingerprint)
                .build();
    }

    @Test
    void builder_produces_v1_schema_report() {
        CanonicalReport r = sampleReport();
        assertEquals("carvetrace.report.v1", r.getSchemaVersion());
        assertEquals(CanonicalReport.Verdict.VERIFIED, r.getVerdict());
        assertEquals(1000L, r.getMatchedCount());
    }

    @Test
    void serializer_is_deterministic_two_separate_builds() {
        CanonicalReport a = sampleReport();
        CanonicalReport b = sampleReport();
        byte[] sa = CanonicalReportSerializer.serialize(a);
        byte[] sb = CanonicalReportSerializer.serialize(b);
        assertArrayEquals(
                sa,
                sb,
                "two builds with the same inputs MUST produce byte-identical canonical bytes");
    }

    @Test
    void canonical_hash_is_sha256_of_serialized_bytes() throws Exception {
        CanonicalReport r = sampleReport();
        byte[] bytes = CanonicalReportSerializer.serialize(r);
        byte[] hash = CanonicalReportSerializer.canonicalHash(r);
        byte[] expected = java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
        assertArrayEquals(expected, hash);
    }

    @Test
    void sign_then_verify_roundtrip() throws GeneralSecurityException {
        CanonicalReport r = sampleReport();
        Attestation att = AttestationSigner.sign(r, kp.getPrivate(), fingerprint, 1715817600000L);
        AttestationVerifier.Result result = AttestationVerifier.verify(r, att, kp.getPublic());
        assertTrue(result.ok(), () -> "verification MUST pass ; got: " + result);
        assertEquals(AttestationVerifier.Reason.VERIFIED, result.reason());
    }

    @Test
    void verify_detects_tampered_canonical_report() throws GeneralSecurityException {
        CanonicalReport r = sampleReport();
        Attestation att = AttestationSigner.sign(r, kp.getPrivate(), fingerprint, 1715817600000L);
        // Tamper the report after signing : change matched_count.
        CanonicalReport tampered = r.toBuilder().setMatchedCount(999L).build();
        AttestationVerifier.Result result =
                AttestationVerifier.verify(tampered, att, kp.getPublic());
        assertFalse(result.ok(), "tampered report MUST fail verification");
        assertEquals(AttestationVerifier.Reason.CANONICAL_HASH_MISMATCH, result.reason());
    }

    @Test
    void verify_detects_wrong_public_key() throws Exception {
        CanonicalReport r = sampleReport();
        Attestation att = AttestationSigner.sign(r, kp.getPrivate(), fingerprint, 1715817600000L);
        // Use a different key for verification.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair other = g.generateKeyPair();
        AttestationVerifier.Result result = AttestationVerifier.verify(r, att, other.getPublic());
        assertFalse(result.ok());
        assertEquals(
                AttestationVerifier.Reason.FINGERPRINT_MISMATCH,
                result.reason(),
                "wrong key MUST be caught at the fingerprint check (cheaper than ECDSA)");
    }

    @Test
    void verify_detects_unknown_schema_version() throws GeneralSecurityException {
        CanonicalReport r =
                sampleReport().toBuilder().setSchemaVersion("carvetrace.report.v999").build();
        Attestation att = AttestationSigner.sign(r, kp.getPrivate(), fingerprint, 1715817600000L);
        AttestationVerifier.Result result = AttestationVerifier.verify(r, att, kp.getPublic());
        assertFalse(result.ok());
        assertEquals(AttestationVerifier.Reason.SCHEMA_VERSION_UNKNOWN, result.reason());
    }

    @Test
    void anomalies_round_trip_through_signing() throws GeneralSecurityException {
        CanonicalReport r =
                sampleReport().toBuilder()
                        .setVerdict(CanonicalReport.Verdict.TAMPERING_DETECTED)
                        .addAnomalies(
                                Anomaly.newBuilder()
                                        .setType(Anomaly.Type.TAMPERING)
                                        .setTxId("tx-9")
                                        .addFieldDiffs(
                                                FieldDiff.newBuilder()
                                                        .setFieldName("amount")
                                                        .setCarveValue("100")
                                                        .setSourceValue("999")
                                                        .build())
                                        .setEventHash(ByteString.copyFrom(new byte[32]))
                                        .build())
                        .setArticle12Mapping(
                                Article12Coverage.newBuilder()
                                        .setArticle122A(Article12Coverage.ComplianceStatus.VERIFIED)
                                        .build())
                        .build();
        Attestation att = AttestationSigner.sign(r, kp.getPrivate(), fingerprint, 1715817600000L);
        AttestationVerifier.Result result = AttestationVerifier.verify(r, att, kp.getPublic());
        assertTrue(result.ok());
    }

    @Test
    void signed_payload_is_canonicalHash_concat_chainRoot_concat_hlcBE() {
        CanonicalReport r = sampleReport();
        byte[] hash = CanonicalReportSerializer.canonicalHash(r);
        byte[] payload = AttestationSigner.signedPayload(hash, r);
        assertEquals(
                32 + 32 + 8, payload.length, "payload MUST be 72 bytes : hash || root || hlcBE");
        // hash prefix
        for (int i = 0; i < 32; i++) assertEquals(hash[i], payload[i]);
        // root middle (all zeros in the sample)
        for (int i = 32; i < 64; i++) assertEquals(0, payload[i]);
        // hlc big-endian suffix
        long hlc = r.getGeneratedAtHlc();
        for (int i = 0; i < 8; i++) {
            assertEquals((byte) (hlc >>> ((7 - i) * 8)), payload[64 + i]);
        }
    }
}
