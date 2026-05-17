/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.retention;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.lifecycle.proto.RetentionProof;
import com.carvetrace.verify.MerkleTree;
import com.google.protobuf.ByteString;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class RetentionProofTest {

    private static KeyPair kp;
    private static byte[] fingerprint;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = MessageDigest.getInstance("SHA-256").digest(kp.getPublic().getEncoded());
    }

    /** Build a 4-leaf Merkle tree, sign a proof for leaf 2, verify. */
    @Test
    void honest_proof_for_a_real_inclusion_verifies() throws Exception {
        byte[] e0 = MessageDigest.getInstance("SHA-256").digest("evt-0".getBytes());
        byte[] e1 = MessageDigest.getInstance("SHA-256").digest("evt-1".getBytes());
        byte[] e2 = MessageDigest.getInstance("SHA-256").digest("evt-2".getBytes());
        byte[] e3 = MessageDigest.getInstance("SHA-256").digest("evt-3".getBytes());
        byte[] root = MerkleTree.computeRoot(List.of(e0, e1, e2, e3));
        // Sibling path for leaf at index 2 : sibling = e3 ; parent's sibling = SHA256(e0||e1).
        byte[] parent01 = sha(concat(e0, e1));
        List<byte[]> path = List.of(e3, parent01);

        RetentionProof proof =
                new RetentionProofBuilder()
                        .proofGeneratedAtHlc(1715817600000L)
                        .event(e2, 1715731200000L, "ai.inference")
                        .retention(
                                1715731200000L,
                                1715731200000L + Duration.ofDays(365).toMillis(),
                                "P365D")
                        .inclusion(root, path, 2)
                        .producerKeyFingerprint(fingerprint)
                        .signAndBuild(kp.getPrivate());
        RetentionProofVerifier.Result r = RetentionProofVerifier.verify(proof, kp.getPublic());
        assertTrue(r.ok(), () -> "honest proof MUST verify: " + r);
    }

    @Test
    void below_minimum_retention_is_refused() throws Exception {
        byte[] root = MerkleTree.computeRoot(List.of(new byte[32]));
        RetentionProof p =
                new RetentionProofBuilder()
                        .event(new byte[32], 0, "x")
                        .retention(0, Duration.ofDays(30).toMillis(), "P30D")
                        .inclusion(root, List.of(), 0)
                        .producerKeyFingerprint(fingerprint)
                        .signAndBuild(kp.getPrivate());
        RetentionProofVerifier.Result r = RetentionProofVerifier.verify(p, kp.getPublic());
        assertFalse(r.ok());
        assertEquals(RetentionProofVerifier.Reason.RETENTION_BELOW_MINIMUM, r.reason());
    }

    @Test
    void tampered_event_hash_fails_inclusion() throws Exception {
        byte[] e0 = sha("evt-0".getBytes());
        byte[] root = MerkleTree.computeRoot(List.of(e0));
        RetentionProof p =
                new RetentionProofBuilder()
                        .event(sha("forged".getBytes()), 0, "x")
                        .retention(0, Duration.ofDays(365).toMillis(), "P365D")
                        .inclusion(root, List.of(), 0)
                        .producerKeyFingerprint(fingerprint)
                        .signAndBuild(kp.getPrivate());
        RetentionProofVerifier.Result r = RetentionProofVerifier.verify(p, kp.getPublic());
        assertFalse(r.ok());
        assertEquals(RetentionProofVerifier.Reason.INCLUSION_PROOF_INVALID, r.reason());
    }

    @Test
    void wrong_public_key_fails() throws Exception {
        byte[] e0 = sha("evt-0".getBytes());
        byte[] root = MerkleTree.computeRoot(List.of(e0));
        RetentionProof p =
                new RetentionProofBuilder()
                        .event(e0, 0, "x")
                        .retention(0, Duration.ofDays(365).toMillis(), "P365D")
                        .inclusion(root, List.of(), 0)
                        .producerKeyFingerprint(fingerprint)
                        .signAndBuild(kp.getPrivate());
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair other = g.generateKeyPair();
        RetentionProofVerifier.Result r = RetentionProofVerifier.verify(p, other.getPublic());
        assertFalse(r.ok());
        assertEquals(RetentionProofVerifier.Reason.FINGERPRINT_MISMATCH, r.reason());
    }

    @Test
    void signature_corruption_fails() throws Exception {
        byte[] e0 = sha("evt-0".getBytes());
        byte[] root = MerkleTree.computeRoot(List.of(e0));
        RetentionProof good =
                new RetentionProofBuilder()
                        .event(e0, 0, "x")
                        .retention(0, Duration.ofDays(365).toMillis(), "P365D")
                        .inclusion(root, List.of(), 0)
                        .producerKeyFingerprint(fingerprint)
                        .signAndBuild(kp.getPrivate());
        // Flip a byte of the signature.
        byte[] sig = good.getAttestationSignature().toByteArray();
        sig[sig.length / 2] ^= 0x01;
        RetentionProof tampered =
                good.toBuilder().setAttestationSignature(ByteString.copyFrom(sig)).build();
        RetentionProofVerifier.Result r = RetentionProofVerifier.verify(tampered, kp.getPublic());
        assertFalse(r.ok());
        // Could surface as either SIGNATURE_INVALID or SIGNATURE_FAILURE depending on
        // whether BC raises a parsing error.
        assertTrue(
                r.reason() == RetentionProofVerifier.Reason.SIGNATURE_INVALID
                        || r.reason() == RetentionProofVerifier.Reason.SIGNATURE_FAILURE,
                () -> "got: " + r);
    }

    @Test
    void policy_validator_refuses_short_default() {
        IllegalArgumentException e =
                assertThrows(
                        IllegalArgumentException.class,
                        () ->
                                RetentionPolicyValidator.validate(
                                        Duration.ofDays(90), Map.of(), "ARCHIVE"));
        assertTrue(e.getMessage().contains("AI Act Article 12.3 minimum"));
    }

    @Test
    void policy_validator_refuses_unknown_strategy() {
        IllegalArgumentException e =
                assertThrows(
                        IllegalArgumentException.class,
                        () ->
                                RetentionPolicyValidator.validate(
                                        Duration.ofDays(365), Map.of(), "BOGUS"));
        assertTrue(e.getMessage().contains("unknown retention strategy"));
    }

    @Test
    void iso_duration_parser_handles_days_and_years() {
        assertEquals(Duration.ofDays(180), RetentionPolicyValidator.parseIso8601("P180D"));
        assertEquals(Duration.ofDays(365 * 5L), RetentionPolicyValidator.parseIso8601("P5Y"));
    }

    private static byte[] sha(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /** Suppress unused-import warning for ArrayList. */
    @SuppressWarnings("unused")
    private static void touch() {
        new ArrayList<byte[]>();
    }
}
